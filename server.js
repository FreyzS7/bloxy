// Load environment variables from .env file
require('dotenv').config();

const express = require('express');
const cors = require('cors');
const axios = require('axios');
const app = express();
const PORT = process.env.PORT || 3001;

// Roblox authentication - Add your tokens here
const ROBLOX_AUTH = {
    // Option 1: Use .ROBLOSECURITY cookie (most common)
    cookie: process.env.ROBLOX_COOKIE || '', // Set this in .env file
    
    // Option 2: Or use bearer token if you have one
    bearerToken: process.env.ROBLOX_TOKEN || '',
    
    // CSRF token will be fetched automatically when needed
    csrfToken: null
};

console.log('Loading environment variables...');
console.log('ROBLOX_COOKIE length:', ROBLOX_AUTH.cookie ? ROBLOX_AUTH.cookie.length : 0);
console.log('ROBLOX_COOKIE starts with _|WARNING:', ROBLOX_AUTH.cookie.startsWith('_|WARNING:'));

// Function to get CSRF token when needed
async function getCSRFToken() {
    if (!ROBLOX_AUTH.cookie && !ROBLOX_AUTH.bearerToken) {
        console.log('No authentication credentials available for CSRF token');
        return null;
    }
    
    try {
        const headers = {};
        if (ROBLOX_AUTH.cookie) {
            headers['Cookie'] = `.ROBLOSECURITY=${ROBLOX_AUTH.cookie}`;
        }
        if (ROBLOX_AUTH.bearerToken) {
            headers['Authorization'] = `Bearer ${ROBLOX_AUTH.bearerToken}`;
        }
        
        console.log('Attempting to get CSRF token...');
        
        // Make a POST request to any endpoint to get CSRF token
        const response = await axios.post('https://auth.roblox.com/v2/logout', {}, {
            headers,
            validateStatus: status => status === 403 // We expect 403 with CSRF token
        });
        
        ROBLOX_AUTH.csrfToken = response.headers['x-csrf-token'];
        console.log('CSRF token obtained successfully:', ROBLOX_AUTH.csrfToken ? 'Yes' : 'No');
        return ROBLOX_AUTH.csrfToken;
    } catch (error) {
        console.error('Failed to get CSRF token:', error.message);
        if (error.response) {
            console.error('Response status:', error.response.status);
            console.error('Response headers:', error.response.headers);
        }
        return null;
    }
}

// Function to create authenticated headers for Roblox requests
function createAuthHeaders(additionalHeaders = {}) {
    const headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Accept': 'application/json',
        'Accept-Language': 'en-US,en;q=0.9',
        'Accept-Encoding': 'gzip, deflate, br',
        'Cache-Control': 'no-cache',
        'Origin': 'https://www.roblox.com',
        'Referer': 'https://www.roblox.com/',
        'Sec-Fetch-Dest': 'empty',
        'Sec-Fetch-Mode': 'cors',
        'Sec-Fetch-Site': 'same-site',
        ...additionalHeaders
    };
    
    // Add authentication
    if (ROBLOX_AUTH.cookie) {
        headers['Cookie'] = `.ROBLOSECURITY=${ROBLOX_AUTH.cookie}`;
    }
    if (ROBLOX_AUTH.bearerToken) {
        headers['Authorization'] = `Bearer ${ROBLOX_AUTH.bearerToken}`;
    }
    if (ROBLOX_AUTH.csrfToken) {
        headers['X-CSRF-TOKEN'] = ROBLOX_AUTH.csrfToken;
    }
    
    return headers;
}

// Initialize CSRF token on startup if we have auth credentials
if (ROBLOX_AUTH.cookie || ROBLOX_AUTH.bearerToken) {
    getCSRFToken().then(() => {
        console.log('Authentication initialized');
    });
}

// Enable CORS for all routes
app.use(cors({
    origin: '*', // Be more restrictive in production
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With']
}));

// Parse JSON bodies
app.use(express.json());

// Rate limiting to avoid getting blocked
const requestMap = new Map();
const RATE_LIMIT = 100; // requests per minute
const RATE_WINDOW = 60000; // 1 minute

function rateLimit(req, res, next) {
    const ip = req.ip;
    const now = Date.now();
    
    if (!requestMap.has(ip)) {
        requestMap.set(ip, []);
    }
    
    const requests = requestMap.get(ip);
    const validRequests = requests.filter(time => now - time < RATE_WINDOW);
    
    if (validRequests.length >= RATE_LIMIT) {
        return res.status(429).json({ error: 'Rate limit exceeded' });
    }
    
    validRequests.push(now);
    requestMap.set(ip, validRequests);
    next();
}

app.use(rateLimit);

// Generic proxy endpoint
app.all('/proxy/*', async (req, res) => {
    try {
        // Extract the target URL from the path
        const targetUrl = req.path.replace('/proxy/', '');
        
        // Validate that it's a Roblox URL
        if (!targetUrl.includes('roblox.com') && !targetUrl.includes('rbxcdn.com')) {
            return res.status(400).json({ error: 'Only Roblox URLs are allowed' });
        }
        
        // Prepare request config
        const config = {
            method: req.method,
            url: `https://${targetUrl}`,
            headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
                'Accept': req.headers.accept || '*/*',
                'Accept-Language': 'en-US,en;q=0.9',
                'Cache-Control': 'no-cache',
                'Pragma': 'no-cache'
            },
            timeout: 10000,
            maxRedirects: 5
        };

        // Add query parameters
        if (Object.keys(req.query).length > 0) {
            config.params = req.query;
        }

        // Add request body for POST/PUT requests
        if (['POST', 'PUT', 'PATCH'].includes(req.method) && req.body) {
            config.data = req.body;
            config.headers['Content-Type'] = req.headers['content-type'] || 'application/json';
        }

        // Make the request
        const response = await axios(config);
        
        // Set appropriate headers
        res.set({
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Requested-With'
        });

        // Forward content type if available
        if (response.headers['content-type']) {
            res.set('Content-Type', response.headers['content-type']);
        }

        res.status(response.status).send(response.data);

    } catch (error) {
        console.error('Proxy error:', error.message);
        
        if (error.response) {
            res.status(error.response.status).json({
                error: 'Proxy request failed',
                status: error.response.status,
                message: error.response.statusText
            });
        } else if (error.request) {
            res.status(503).json({
                error: 'Network error',
                message: 'Unable to reach Roblox servers'
            });
        } else {
            res.status(500).json({
                error: 'Internal server error',
                message: error.message
            });
        }
    }
});

// Specific endpoints for common Roblox API calls
app.get('/api/users/:userId', async (req, res) => {
    try {
        const userId = req.params.userId;
        const response = await axios.get(`https://users.roblox.com/v1/users/${userId}`, {
            headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
        });
        
        res.json(response.data);
    } catch (error) {
        res.status(error.response?.status || 500).json({
            error: 'Failed to fetch user data',
            message: error.message
        });
    }
});

app.get('/api/games/:placeId', async (req, res) => {
    try {
        const placeId = req.params.placeId;
        const response = await axios.get(`https://games.roblox.com/v1/games/${placeId}`, {
            headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
        });
        
        res.json(response.data);
    } catch (error) {
        res.status(error.response?.status || 500).json({
            error: 'Failed to fetch game data',
            message: error.message
        });
    }
});

// Get game votes by universe ID (now with authentication)
app.get('/api/games/:universeId/votes', async (req, res) => {
    try {
        const universeId = req.params.universeId;
        
        // Validate universe ID is a number
        if (isNaN(universeId) || universeId <= 0) {
            return res.status(400).json({
                error: 'Invalid universe ID',
                message: 'Universe ID must be a positive number'
            });
        }
        
        // Check if we have authentication
        if (!ROBLOX_AUTH.cookie && !ROBLOX_AUTH.bearerToken) {
            return res.status(401).json({
                error: 'Authentication required',
                message: 'This endpoint requires Roblox authentication. Please set ROBLOX_COOKIE or ROBLOX_TOKEN environment variable.',
                universeId: universeId
            });
        }
        
        // Ensure we have a CSRF token
        if (!ROBLOX_AUTH.csrfToken) {
            await getCSRFToken();
        }
        
        const headers = createAuthHeaders();
        
        console.log(`Making authenticated request for universe ${universeId}`);
        
        const response = await axios.get(`https://games.roblox.com/v1/games/${universeId}/votes`, {
            headers,
            timeout: 15000,
            validateStatus: status => status < 500
        });
        
        if (response.status === 200) {
            console.log(`Successfully fetched votes for universe ${universeId}`);
            res.json(response.data);
        } else if (response.status === 401) {
            // Token might be expired or invalid
            console.log('Authentication failed, attempting to refresh CSRF token');
            await getCSRFToken();
            
            // Retry with new token
            const retryResponse = await axios.get(`https://games.roblox.com/v1/games/${universeId}/votes`, {
                headers: createAuthHeaders(),
                timeout: 15000
            });
            
            res.json(retryResponse.data);
        } else {
            res.status(response.status).json({
                error: 'Failed to fetch game votes',
                status: response.status,
                message: response.data?.message || response.statusText,
                universeId: universeId
            });
        }
        
    } catch (error) {
        console.error(`Error fetching votes for universe ${req.params.universeId}:`, error.message);
        
        if (error.response) {
            res.status(error.response.status).json({
                error: 'Failed to fetch game votes',
                status: error.response.status,
                message: error.response.data?.message || error.response.statusText,
                universeId: req.params.universeId
            });
        } else {
            res.status(500).json({
                error: 'Failed to fetch game votes',
                message: error.message,
                universeId: req.params.universeId
            });
        }
    }
});

// Get games by universe IDs (supports multiple IDs)
app.get('/api/games', async (req, res) => {
    try {
        const { universeIds } = req.query;
        
        if (!universeIds) {
            return res.status(400).json({
                error: 'Missing required parameter',
                message: 'universeIds query parameter is required'
            });
        }
        
        // Handle both single ID and comma-separated multiple IDs
        const idsArray = Array.isArray(universeIds) ? universeIds : universeIds.split(',');
        
        // Validate all IDs are numbers
        const validIds = idsArray.filter(id => !isNaN(id) && id.trim() !== '');
        
        if (validIds.length === 0) {
            return res.status(400).json({
                error: 'Invalid universe IDs',
                message: 'At least one valid numeric universe ID is required'
            });
        }
        
        // Roblox API expects comma-separated string
        const universeIdsParam = validIds.join(',');
        
        const response = await axios.get('https://games.roblox.com/v1/games', {
            params: {
                universeIds: universeIdsParam
            },
            headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
                'Accept': 'application/json',
                'Accept-Language': 'en-US,en;q=0.9',
                'Cache-Control': 'no-cache'
            },
            timeout: 10000
        });
        
        res.json(response.data);
    } catch (error) {
        console.error('Error fetching games by universe IDs:', error.message);
        
        if (error.response) {
            res.status(error.response.status).json({
                error: 'Failed to fetch games data',
                status: error.response.status,
                message: error.response.data?.message || error.response.statusText,
                requestedIds: req.query.universeIds
            });
        } else {
            res.status(500).json({
                error: 'Failed to fetch games data',
                message: error.message,
                requestedIds: req.query.universeIds
            });
        }
    }
});

// Health check endpoint
app.get('/health', (req, res) => {
    res.json({ 
        status: 'OK', 
        timestamp: new Date().toISOString(),
        uptime: process.uptime()
    });
});

// Debug endpoint to test universe ID validity (now with auth)
app.get('/debug/games/:universeId', async (req, res) => {
    const universeId = req.params.universeId;
    
    try {
        // Test both authenticated and non-authenticated requests
        const results = {
            universeId: universeId,
            authStatus: {
                hasCookie: !!ROBLOX_AUTH.cookie,
                hasToken: !!ROBLOX_AUTH.bearerToken,
                hasCSRF: !!ROBLOX_AUTH.csrfToken
            },
            tests: {}
        };
        
        // Test 1: Basic game info (usually doesn't need auth)
        try {
            const gameInfoResponse = await axios.get(`https://games.roblox.com/v1/games`, {
                params: { universeIds: universeId },
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                }
            });
            
            results.tests.gameInfo = {
                success: true,
                status: gameInfoResponse.status,
                gameExists: gameInfoResponse.data.data && gameInfoResponse.data.data.length > 0,
                gameData: gameInfoResponse.data.data?.[0] || null
            };
        } catch (error) {
            results.tests.gameInfo = {
                success: false,
                error: error.message,
                status: error.response?.status
            };
        }
        
        // Test 2: Votes without auth
        try {
            const votesResponse = await axios.get(`https://games.roblox.com/v1/games/${universeId}/votes`, {
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                },
                validateStatus: () => true
            });
            
            results.tests.votesNoAuth = {
                status: votesResponse.status,
                success: votesResponse.status === 200,
                data: votesResponse.status === 200 ? votesResponse.data : null,
                error: votesResponse.status !== 200 ? votesResponse.statusText : null
            };
        } catch (error) {
            results.tests.votesNoAuth = {
                success: false,
                error: error.message
            };
        }
        
        // Test 3: Votes with auth (if available)
        if (ROBLOX_AUTH.cookie || ROBLOX_AUTH.bearerToken) {
            try {
                if (!ROBLOX_AUTH.csrfToken) {
                    await getCSRFToken();
                }
                
                const votesAuthResponse = await axios.get(`https://games.roblox.com/v1/games/${universeId}/votes`, {
                    headers: createAuthHeaders(),
                    validateStatus: () => true
                });
                
                results.tests.votesWithAuth = {
                    status: votesAuthResponse.status,
                    success: votesAuthResponse.status === 200,
                    data: votesAuthResponse.status === 200 ? votesAuthResponse.data : null,
                    error: votesAuthResponse.status !== 200 ? votesAuthResponse.statusText : null
                };
            } catch (error) {
                results.tests.votesWithAuth = {
                    success: false,
                    error: error.message
                };
            }
        } else {
            results.tests.votesWithAuth = {
                success: false,
                error: 'No authentication credentials provided'
            };
        }
        
        results.timestamp = new Date().toISOString();
        res.json(results);
        
    } catch (error) {
        res.status(500).json({
            error: 'Debug request failed',
            message: error.message,
            universeId: universeId
        });
    }
});

// Start server
app.listen(PORT, () => {
    console.log(`Roblox proxy server running on port ${PORT}`);
    console.log(`Health check: http://localhost:${PORT}/health`);
    console.log(`\nAuthentication status:`);
    console.log(`- Cookie provided: ${!!ROBLOX_AUTH.cookie}`);
    console.log(`- Token provided: ${!!ROBLOX_AUTH.bearerToken}`);
    console.log(`\nAvailable endpoints:`);
    console.log(`- Generic proxy: http://localhost:${PORT}/proxy/[roblox-url]`);
    console.log(`- User info: http://localhost:${PORT}/api/users/[userId]`);
    console.log(`- Games by universe IDs: http://localhost:${PORT}/api/games?universeIds=100,200`);
    console.log(`- Game votes (requires auth): http://localhost:${PORT}/api/games/[universeId]/votes`);
    console.log(`- Debug endpoint: http://localhost:${PORT}/debug/games/[universeId]`);
    
    if (!ROBLOX_AUTH.cookie && !ROBLOX_AUTH.bearerToken) {
        console.log(`\n⚠️  WARNING: No Roblox authentication provided!`);
        console.log(`   Some endpoints (like votes) may not work without authentication.`);
        console.log(`   Set ROBLOX_COOKIE environment variable or edit the script directly.`);
    }
});

module.exports = app;