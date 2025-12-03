import crypto from 'crypto';
import axios from 'axios';

class NetSuiteAuthService {
    constructor() {
        // Note: PKCE challenges are now stored in express session, not in-memory
    }

    // Generate PKCE challenge
    generatePKCE() {
        const verifier = this.base64URLEncode(crypto.randomBytes(32));
        const challenge = this.base64URLEncode(
            crypto.createHash('sha256').update(verifier).digest()
        );

        return {
            code_verifier: verifier,
            code_challenge: challenge,
            code_challenge_method: 'S256'
        };
    }

    base64URLEncode(buffer) {
        return buffer.toString('base64')
            .replace(/\+/g, '-')
            .replace(/\//g, '_')
            .replace(/=/g, '');
    }

    // Generate OAuth 2.0 authorization URL
    getAuthorizationUrl(sessionId, config, expressSession) {
        const pkce = this.generatePKCE();

        // Store PKCE verifier in express session (persists across server restarts)
        expressSession[pkce] = {
            verifier: pkce.code_verifier,
            config,
            timestamp: new Date().toISOString()
        };

        const params = new URLSearchParams({
            response_type: 'code',
            client_id: config.clientId,
            redirect_uri: config.redirectUri || 'https://ai-connector-server.onrender.com/api/auth/callback',
            scope: config.scope || 'mcp',
            state: config.state || sessionId,
            code_challenge: pkce.code_challenge,
            code_challenge_method: pkce.code_challenge_method
        });

        // NetSuite OAuth 2.0 authorization endpoint
        const authUrl = `https://${config.accountId}.app.netsuite.com/app/login/oauth2/authorize.nl?${params}`;

        console.log('Generated auth URL with PKCE challenge stored in session');
        return authUrl;
    }

// netsuiteAuth.js
async exchangeCodeForTokens(code, pkceVerifier, pkceData) {
    if (!pkceVerifier || !pkceData) {
        console.error('PKCE data missing for token exchange');
        throw new Error('Invalid OAuth session. Please reconnect.');
    }

    const { accountId, clientId, clientSecret, redirectUri } = pkceData;

    try {
        // NetSuite token endpoint - PKCE flow
        const tokenUrl = `https://${accountId}.suitetalk.api.netsuite.com/services/rest/auth/oauth2/v1/token`;

        const params = {
            grant_type: 'authorization_code',
            code: code,
            redirect_uri: redirectUri || 'https://ai-connector-server.onrender.com/api/auth/callback',
            client_id: clientId,
            code_verifier: pkceVerifier
        };

        if (clientSecret) {
            params.client_secret = clientSecret;
        }

        console.log('Exchanging code for tokens at:', tokenUrl);
        console.log('Using client_id:', clientId, 'accountId:', accountId);

        const response = await axios.post(tokenUrl, new URLSearchParams(params), {
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            }
        });

        console.log('Token exchange successful');

        return {
            access_token: response.data.access_token,
            refresh_token: response.data.refresh_token,
            expires_in: response.data.expires_in,
            token_type: response.data.token_type,
            accountId: accountId
        };
    } catch (error) {
        console.error('Token exchange error details:', error.response?.data || error.message);
        throw new Error(`Failed to exchange authorization code for tokens: ${error.response?.status || error.message}`);
    }
}


    // Refresh access token
    async refreshAccessToken(refreshToken, config) {
        try {
            // NetSuite token endpoint - use suitetalk.api domain for OAuth token exchange
            const tokenUrl = `https://${config.accountId}.suitetalk.api.netsuite.com/services/rest/auth/oauth2/v1/token`;

            // For Public Client: include client_id in body
            const params = {
                grant_type: 'refresh_token',
                refresh_token: refreshToken,
                client_id: config.clientId
            };

            // Only add client_secret if it exists (for confidential clients)
            if (config.clientSecret) {
                params.client_secret = config.clientSecret;
            }

            console.log('Refreshing token for account:', config.accountId);

            // For Public Client: No Authorization header, all params in body
            const response = await axios.post(
                tokenUrl,
                new URLSearchParams(params),
                {
                    headers: {
                        'Content-Type': 'application/x-www-form-urlencoded',
                        'Accept': 'application/json',
                        'Accept-Encoding': 'gzip, deflate, br'
                    },
                    decompress: true
                }
            );



            return {
                access_token: response.data.access_token,
                refresh_token: response.data.refresh_token,
                expires_in: response.data.expires_in,
                token_type: response.data.token_type
            };
        } catch (error) {
            console.error('Token refresh error:', error.response?.data || error.message);
            throw new Error('Failed to refresh access token');
        }
    }

    // No longer needed - sessions are managed by express-session with file store
}

export default new NetSuiteAuthService();

