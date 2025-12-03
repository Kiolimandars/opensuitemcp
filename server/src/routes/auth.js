import express from 'express';
import netsuiteAuth from '../services/netsuiteAuth.js';
import mcpService from '../services/mcpService.js';
import crypto from 'crypto';

const router = express.Router();

// Initiate OAuth flow
// Simple in-memory store for PKCE/state — could be replaced with Redis for production
const oauthSessions = new Map();


router.post('/connect', (req, res) => {
  try {
    const { accountId, clientId, scope } = req.body;
    if (!accountId || !clientId) {
      return res.status(400).json({ error: 'Account ID and Client ID are required' });
    }

    // 1️⃣ Generate PKCE verifier & challenge
    const pkceData = netsuiteAuth.generatePKCE(); // { code_verifier, code_challenge }

    // 2️⃣ Generate a random sessionKey for temporary storage
    const sessionKey = crypto.randomBytes(12).toString('hex');

    // 3️⃣ Store PKCE and client info in temporary store
    oauthSessions.set(sessionKey, {
      pkce: pkceData.code_verifier,
      accountId,
      clientId,
      scope: scope || 'mcp',
      redirectUri: `${process.env.API_URL || 'https://ai-connector-server.onrender.com'}/api/auth/callback`
    });

    // 4️⃣ Encode sessionKey in state (Base64 JSON)
    const state = Buffer.from(JSON.stringify({ sessionKey })).toString('base64');

    // 5️⃣ Build auth URL
    const authUrl = `https://${accountId}.app.netsuite.com/app/login/oauth2/authorize.nl?` +
      new URLSearchParams({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: oauthSessions.get(sessionKey).redirectUri,
        scope: scope || 'mcp',
        state,
        code_challenge: pkceData.code_challenge,
        code_challenge_method: 'S256'
      }).toString();

    console.log('Generated auth URL with PKCE challenge stored in temporary store');
    res.json({ authUrl });

  } catch (error) {
    console.error('Auth initiation error:', error);
    res.status(500).json({ error: 'Failed to initiate OAuth flow' });
  }
});






router.get('/callback', async (req, res) => {
  try {
    const { code, state, error } = req.query;

    if (error) {
      console.error('OAuth error from NetSuite:', error);
      return res.send(`<html><body><script>
        window.opener.postMessage({ type: 'oauth_error', error: '${error}' }, '*');
        window.close();
      </script><p>Authorization failed.</p></body></html>`);
    }

    if (!code || !state) {
      return res.send(`<html><body><script>
        window.opener.postMessage({ type: 'oauth_error', error: 'missing_code_or_state' }, '*');
        window.close();
      </script><p>Authorization failed.</p></body></html>`);
    }

    // 1️⃣ Decode state to get sessionKey
    let sessionKey;
    try {
      const stateObj = JSON.parse(Buffer.from(state, 'base64').toString('utf8'));
      sessionKey = stateObj.sessionKey;
    } catch (err) {
      throw new Error('Invalid OAuth state');
    }

    // 2️⃣ Retrieve PKCE and client info from temporary store
    const pkceData = oauthSessions.get(sessionKey);
    if (!pkceData) throw new Error('Invalid OAuth state — session mismatch');

    // 3️⃣ Exchange code for tokens using PKCE
    const tokens = await netsuiteAuth.exchangeCodeForTokens(code, pkceData.pkce, pkceData);

    // 4️⃣ Remove from temporary store
    oauthSessions.delete(sessionKey);

    // 5️⃣ Store tokens in session
    req.session.netsuiteTokens = {
      ...tokens,
      expiresAt: new Date(Date.now() + tokens.expires_in * 1000).toISOString()
    };
    req.session.isAuthenticated = true;

    // 6️⃣ Optional: MCP init + refresh callback
    const refreshTokenCallback = async () => {
      const newTokens = await netsuiteAuth.refreshAccessToken(tokens.refresh_token, {
        accountId: tokens.accountId,
        clientId: tokens.clientId
      });
      req.session.netsuiteTokens = {
        ...req.session.netsuiteTokens,
        ...newTokens,
        expiresAt: new Date(Date.now() + newTokens.expires_in * 1000).toISOString()
      };
      return req.session.netsuiteTokens;
    };

    await mcpService.initializeMCPConnection(req.session.id, {
      accountId: tokens.accountId,
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token,
      expiresAt: req.session.netsuiteTokens.expiresAt
    }, refreshTokenCallback);

    // 7️⃣ Notify frontend
    res.send(`<html><body><script>
      window.opener.postMessage({ type: 'oauth_success' }, '*');
      window.close();
    </script><p>Authorization successful!</p></body></html>`);

  } catch (error) {
    console.error('OAuth callback error:', error);
    res.send(`<html><body><script>
      window.opener.postMessage({ type: 'oauth_error', error: 'auth_failed' }, '*');
      window.close();
    </script><p>Authorization failed.</p></body></html>`);
  }
});



// Refresh token
router.post('/refresh', async (req, res) => {
    try {
        const { refreshToken, accountId, clientId } = req.body;

        if (!refreshToken || !accountId || !clientId) {
            return res.status(400).json({
                error: 'Refresh token, account ID, and client ID are required'
            });
        }

        const tokens = await netsuiteAuth.refreshAccessToken(refreshToken, {
            accountId,
            clientId
        });

        // Update session tokens
        req.session.netsuiteTokens = {
            ...req.session.netsuiteTokens,
            ...tokens
        };

        res.json({ success: true, tokens });
    } catch (error) {
        console.error('Token refresh error:', error);
        res.status(401).json({ error: 'Failed to refresh token' });
    }
});

// Check authentication status
router.get('/status', async (req, res) => {
    const hasTokens = !!req.session.netsuiteTokens;
    const userId = req.session.id;

    // Check if token is expired or about to expire (within 5 minutes)
    if (hasTokens && req.session.netsuiteTokens.expiresAt) {
        const expiresAt = new Date(req.session.netsuiteTokens.expiresAt).getTime();
        const now = Date.now();
        const fiveMinutes = 5 * 60 * 1000;

        if (expiresAt - now < fiveMinutes) {
            console.log('⚠️ Access token expired or expiring soon - refreshing...');
            try {
                const newTokens = await netsuiteAuth.refreshAccessToken(
                    req.session.netsuiteTokens.refresh_token,
                    {
                        accountId: req.session.netsuiteTokens.accountId,
                        clientId: req.session.netsuiteTokens.clientId
                    }
                );

                const newExpiresAt = new Date(Date.now() + (newTokens.expires_in * 1000)).toISOString();
                req.session.netsuiteTokens = {
                    ...req.session.netsuiteTokens,
                    ...newTokens,
                    expiresAt: newExpiresAt
                };

                console.log('✅ Access token refreshed successfully');
            } catch (error) {
                console.error('❌ Failed to refresh token:', error.message);
                // Token refresh failed - clear session
                req.session.netsuiteTokens = null;
                req.session.isAuthenticated = false;
                return res.json({
                    isAuthenticated: false,
                    mcpConnected: false,
                    error: 'Session expired. Please reconnect to NetSuite.'
                });
            }
        }
    }

    // Check if MCP connection is actually active and healthy
    let mcpConnected = mcpService.hasActiveConnection(userId);

    // If we have tokens but MCP is not connected, try to restore it (e.g., after server restart)
    if (hasTokens && !mcpConnected && req.session.netsuiteTokens) {
        console.log('⚠️ Tokens exist but MCP not connected - attempting to restore connection...');

        try {
            // Create refresh token callback
            const netsuiteAuth = (await import('../services/netsuiteAuth.js')).default;
            const refreshTokenCallback = async () => {
                console.log('Refreshing NetSuite token...');
                const newTokens = await netsuiteAuth.refreshAccessToken(
                    req.session.netsuiteTokens.refresh_token,
                    {
                        accountId: req.session.netsuiteTokens.accountId,
                        clientId: req.session.netsuiteTokens.clientId
                    }
                );

                // Update session with new tokens
                const newExpiresAt = new Date(Date.now() + (newTokens.expires_in * 1000)).toISOString();
                req.session.netsuiteTokens = {
                    ...req.session.netsuiteTokens,
                    ...newTokens,
                    expiresAt: newExpiresAt
                };

                return {
                    ...newTokens,
                    expiresAt: newExpiresAt
                };
            };

            // Try to reconnect MCP
            await mcpService.initializeMCPConnection(userId, {
                accountId: req.session.netsuiteTokens.accountId,
                accessToken: req.session.netsuiteTokens.access_token,
                refreshToken: req.session.netsuiteTokens.refresh_token,
                expiresAt: req.session.netsuiteTokens.expiresAt
            }, refreshTokenCallback);

            mcpConnected = true;
            console.log('✅ MCP connection restored from session');
        } catch (error) {
            console.error('Failed to restore MCP connection:', error.message);
            mcpConnected = false;
        }
    }

    // Only truly authenticated if we have tokens AND MCP is connected
    const isAuthenticated = hasTokens && mcpConnected;

    console.log('Auth status check - Session ID:', userId);
    console.log('Has tokens:', hasTokens);
    console.log('MCP connected:', mcpConnected);
    console.log('Is authenticated:', isAuthenticated);

    // If we have tokens but MCP is not connected, mark as connection error
    const connectionError = hasTokens && !mcpConnected;

    res.json({
        isAuthenticated,
        hasTokens,
        mcpConnected,
        connectionError, // Indicates tokens exist but connection failed
        accountId: req.session.netsuiteTokens?.accountId,
        checkedAt: new Date().toISOString()
    });
});

// Disconnect
router.post('/disconnect', async (req, res) => {
    try {
        const userId = req.session.id;

        // Disconnect MCP
        mcpService.disconnect(userId);

        // Clear conversation history
        const aiService = (await import('../services/aiService.js')).default;
        aiService.clearConversationHistory(userId);

        // Clear session
        req.session.netsuiteTokens = null;
        req.session.isAuthenticated = false;
        req.session.aiProvider = null;

        res.json({ success: true });
    } catch (error) {
        console.error('Disconnect error:', error);
        res.status(500).json({ error: 'Failed to disconnect' });
    }
});

export default router;

