import express from 'express';
import cors from 'cors';
import { createServer } from 'http';
import { Server } from 'socket.io';
import dotenv from 'dotenv';
import chatRoutes from './routes/chat.js';
import authRoutes from './routes/auth.js';
import mcpRoutes from './routes/mcp.js';
import providerRoutes from './routes/provider.js';
import { errorHandler } from './middleware/errorHandler.js';
import { sessionMiddleware } from './middleware/session.js';

dotenv.config();

const app = express();
const httpServer = createServer(app);

// -------------------------
// FIX 1 ⭐ CORS CONFIGURATION
// -------------------------
const allowedOrigins = [
  process.env.CLIENT_URL,               // Render frontend
  'http://localhost:5173',              // Dev
  'https://ai-connector-olyk.onrender.com'
].filter(Boolean);
app.set("trust proxy", 1);

app.use(cors({
  origin: allowedOrigins,
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization'],
}));
// JSON parser
app.use(express.json());

// -------------------------
// FIX 2 ⭐ ORDER MUST BE EXACT: CORS BEFORE SESSION
// -------------------------
app.use(sessionMiddleware);


// -------------------------
// Socket.io config
// -------------------------
const io = new Server(httpServer, {
  cors: {
    origin: allowedOrigins,
    credentials: true,
    methods: ['GET', 'POST'],
  },
});

io.on('connection', (socket) => {
  console.log('Client connected:', socket.id);

  socket.on('join_session', (sessionId) => {
    socket.join(sessionId);
  });

  socket.on('disconnect', () => {
    console.log('Client disconnected:', socket.id);
  });
});

// Make io available to routes
app.set('io', io);

// -------------------------
// Routes
// -------------------------
app.use('/api/auth', authRoutes);
app.use('/api/chat', chatRoutes);
app.use('/api/mcp', mcpRoutes);
app.use('/api/provider', providerRoutes);

// Error handler
app.use(errorHandler);



// -------------------------
// Start server
// -------------------------
const PORT = process.env.PORT || 10000;

httpServer.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
