import session from 'express-session';
import FileStore from 'session-file-store';

const FileStoreSession = FileStore(session);

export const sessionMiddleware = session({
  store: new FileStoreSession({
    path: './sessions',             // MUST be inside project directory on Render
    retries: 0,
    ttl: 7 * 24 * 60 * 60
  }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  name: 'netsuite.sid',
  cookie: {
    secure: true,                  // REQUIRED on Render (HTTPS)
    httpOnly: true,
    sameSite: "none",              // REQUIRED for cross-site cookies
    maxAge: 1000 * 60 * 60 * 24 * 7
  }

  
});


