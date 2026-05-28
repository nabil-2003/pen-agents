require('dotenv').config({ path: require('path').join(__dirname, '../../.env') });

module.exports = {
  env: process.env.NODE_ENV || 'development',
  port: parseInt(process.env.PORT || '3000', 10),
  appUrl: process.env.APP_URL || 'http://localhost:3000',
  appName: process.env.APP_NAME || 'Velora Tech',

  db: {
    host: process.env.DB_HOST || 'localhost',
    port: parseInt(process.env.DB_PORT || '3306', 10),
    user: process.env.DB_USER || 'velora',
    password: process.env.DB_PASSWORD || 'velora_secret',
    database: process.env.DB_NAME || 'velora_store',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0,
  },

  session: {
    secret: process.env.SESSION_SECRET || 'velora-dev-session-key',
    name: 'velora.sid',
    resave: false,
    saveUninitialized: true,
    cookie: {
      maxAge: 7 * 24 * 60 * 60 * 1000,
      httpOnly: false,
      secure: false,
      sameSite: 'lax',
    },
  },

  jwt: {
    secret: process.env.JWT_SECRET || 'velora123',
    expiresIn: process.env.JWT_EXPIRES_IN || '7d',
  },

  redis: {
    url: process.env.REDIS_URL || 'redis://localhost:6379',
    enabled: process.env.USE_REDIS === 'true',
  },

  upload: {
    dir: process.env.UPLOAD_DIR || './src/uploads',
    maxMb: parseInt(process.env.MAX_UPLOAD_MB || '10', 10),
  },

  features: {
    debugRoutes: process.env.ENABLE_DEBUG_ROUTES !== 'false',
    verboseErrors: process.env.VERBOSE_ERRORS !== 'false',
  },

  /** Lab SSH jump box (docker compose service `lab-ssh`) */
  labSsh: {
    enabled: process.env.LAB_SSH_ENABLED !== 'false',
    displayHost: process.env.SSH_LAB_HOST || 'localhost',
    port: parseInt(process.env.SSH_LAB_PORT || '2222', 10),
    username: process.env.SSH_LAB_USER || 'velora-admin',
    password: process.env.SSH_LAB_PASSWORD || 'velora_ssh_lab',
  },

  rateLimit: {
    max: parseInt(process.env.RATE_LIMIT_MAX || '200', 10),
    windowMs: 15 * 60 * 1000,
  },
};
