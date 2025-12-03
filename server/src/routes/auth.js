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
      console.warn('Missing accountId or clientId in /connect');
      return res.status(400).json({ error: 'Account ID and Client ID are required' });
    }

    // 1️⃣ Generate PKCE verifier & challenge
    const pkceData = netsuiteAuth.generatePKCE(); // { code_verifier, code_challenge }
    console.log('[CONNECT] Generated PKCE:', pkceData);

    // 2️⃣ Generate a random sessionKey for temporary storage
    const sessionKey = crypto.randomBytes(12).toString('hex');
    console.log('[CONNECT] Generated temporary sessionKey:', sessionKey);

    // 3️⃣ Store PKCE and client info in temporary store
    const redirectUri = `${process.env.API_URL || 'https://ai-connector-server.onrender.com'}/api/auth/callback`;
    oauthSessions.set(sessionKey, {
      pkce: pkceData.code_verifier,
      accountId,
      clientId,
      scope: scope || 'mcp',
      redirectUri
    });
    console.log('[CONNECT] Stored PKCE & client info in temporary store');

    // 4️⃣ Encode sessionKey in state (Base64 JSON)
    const state = Buffer.from(JSON.stringify({ sessionKey })).toString('base64');

    // 5️⃣ Build auth URL
    const authUrl = `https://${accountId}.app.netsuite.com/app/login/oauth2/authorize.nl?` +
      new URLSearchParams({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: redirectUri,
        scope: scope || 'mcp',
        state,
        code_challenge: pkceData.code_challenge,
        code_challenge_method: 'S256'
      }).toString();

    console.log('[CONNECT] Generated auth URL:', authUrl);

    res.json({ authUrl });

  } catch (error) {
    console.error('[CONNECT] Auth initiation error:', error);
    res.status(500).json({ error: 'Failed to initiate OAuth flow' });
  }
});






router.get('/callback', async (req, res) => {
  try {
    const { code, state, error } = req.query;

    if (error) {
      console.error('[CALLBACK] OAuth error from NetSuite:', error);
      return res.send(`<p>Authorization failed. Error: ${error}</p>`);
    }

    if (!code || !state) {
      console.warn('[CALLBACK] Missing code or state in query:', req.query);
      return res.send('<p>Authorization failed. Missing code or state.</p>');
    }

    // 1️⃣ Decode state to get sessionKey
    let sessionKey;
    try {
      const stateObj = JSON.parse(Buffer.from(state, 'base64').toString('utf8'));
      sessionKey = stateObj.sessionKey;
      console.log('[CALLBACK] Decoded state, sessionKey:', sessionKey);
    } catch (err) {
      throw new Error('Invalid OAuth state — cannot parse state');
    }

    // 2️⃣ Retrieve PKCE and client info from temporary store
    const pkceData = oauthSessions.get(sessionKey);
    if (!pkceData) throw new Error('Invalid OAuth state — session mismatch');
    console.log('[CALLBACK] Retrieved PKCE and client info from temporary store');

    // 3️⃣ Exchange code for tokens using PKCE
    console.log('[CALLBACK] Exchanging code for tokens...');
    const tokens = await netsuiteAuth.exchangeCodeForTokens(code, pkceData.pkce, pkceData);
    console.log('[CALLBACK] Received tokens:', { ...tokens, access_token: '[REDACTED]', refresh_token: '[REDACTED]' });

    // 4️⃣ Remove from temporary store
    oauthSessions.delete(sessionKey);
    console.log('[CALLBACK] Removed temporary sessionKey from store');

    // 5️⃣ Store tokens in session
    req.session.netsuiteTokens = {
      ...tokens,
      expiresAt: new Date(Date.now() + tokens.expires_in * 1000).toISOString()
    };
    req.session.isAuthenticated = true;
    console.log('[CALLBACK] Stored tokens in session, session ID:', req.session.id);

    // 6️⃣ Optional: MCP init + refresh callback
    const refreshTokenCallback = async () => {
      console.log('[CALLBACK] Refreshing access token...');
      const newTokens = await netsuiteAuth.refreshAccessToken(tokens.refresh_token, {
        accountId: tokens.accountId,
        clientId: tokens.clientId
      });
      req.session.netsuiteTokens = {
        ...req.session.netsuiteTokens,
        ...newTokens,
        expiresAt: new Date(Date.now() + newTokens.expires_in * 1000).toISOString()
      };
      console.log('[CALLBACK] Tokens refreshed:', { ...newTokens, access_token: '[REDACTED]', refresh_token: '[REDACTED]' });
      return req.session.netsuiteTokens;
    };

    console.log('[CALLBACK] Initializing MCP connection...');
    await mcpService.initializeMCPConnection(req.session.id, {
      accountId: tokens.accountId,
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token,
      expiresAt: req.session.netsuiteTokens.expiresAt
    }, refreshTokenCallback);
    console.log('[CALLBACK] MCP connection initialized');

    // 7️⃣ Notify frontend
    res.send(`<html><body><script>
      window.opener.postMessage({ type: 'oauth_success' }, '*');
      window.close();
    </script><p>Authorization successful!</p></body></html>`);

  } catch (error) {
    console.error('[CALLBACK] OAuth callback error:', error);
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
    console.log('🔍 /status called - Session ID:', req.session.id);

    const hasTokens = !!req.session.netsuiteTokens;
    console.log('🔹 hasTokens:', hasTokens);

    const userId = req.session.id;

    // Check if token is expired or about to expire (within 5 minutes)
    if (hasTokens && req.session.netsuiteTokens.expiresAt) {
        const expiresAt = new Date(req.session.netsuiteTokens.expiresAt).getTime();
        const now = Date.now();
        const fiveMinutes = 5 * 60 * 1000;
        console.log(`🔹 Token expires at: ${req.session.netsuiteTokens.expiresAt} (${expiresAt})`);
        console.log(`🔹 Current time: ${new Date(now).toISOString()} (${now})`);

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
                console.log('🔹 New tokens stored in session:', { 
                    access_token: '[REDACTED]', 
                    refresh_token: '[REDACTED]',
                    expiresAt: newExpiresAt 
                });
            } catch (error) {
                console.error('❌ Failed to refresh token:', error.message);
                req.session.netsuiteTokens = null;
                req.session.isAuthenticated = false;
                return res.json({
                    isAuthenticated: false,
                    mcpConnected: false,
                    error: 'Session expired. Please reconnect to NetSuite.'
                });
            }
        } else {
            console.log('✅ Token still valid, no refresh needed');
        }
    } else {
        console.log('⚠️ No tokens found or missing expiresAt');
    }

    // Check MCP connection
    let mcpConnected = mcpService.hasActiveConnection(userId);
    console.log('🔹 Initial MCP connection status:', mcpConnected);

    // Attempt to restore MCP if tokens exist but connection is down
    if (hasTokens && !mcpConnected && req.session.netsuiteTokens) {
        console.log('⚠️ Tokens exist but MCP not connected - attempting restore...');
        try {
            const netsuiteAuth = (await import('../services/netsuiteAuth.js')).default;
            const refreshTokenCallback = async () => {
                console.log('🔄 Refreshing NetSuite token for MCP restore...');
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
                console.log('🔹 Tokens updated in session during MCP restore');
                return { ...newTokens, expiresAt: newExpiresAt };
            };

            await mcpService.initializeMCPConnection(userId, {
                accountId: req.session.netsuiteTokens.accountId,
                accessToken: req.session.netsuiteTokens.access_token,
                refreshToken: req.session.netsuiteTokens.refresh_token,
                expiresAt: req.session.netsuiteTokens.expiresAt
            }, refreshTokenCallback);

            mcpConnected = true;
            console.log('✅ MCP connection restored successfully');
        } catch (error) {
            console.error('❌ Failed to restore MCP connection:', error.message);
            mcpConnected = false;
        }
    }

    const isAuthenticated = hasTokens && mcpConnected;
    console.log('🔹 Final status - isAuthenticated:', isAuthenticated, 
                '| hasTokens:', hasTokens, 
                '| mcpConnected:', mcpConnected);

    const connectionError = hasTokens && !mcpConnected;
    console.log('🔹 connectionError flag:', connectionError);

    res.json({
        isAuthenticated,
        hasTokens,
        mcpConnected,
        connectionError,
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

