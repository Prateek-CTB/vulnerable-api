require('dotenv').config();
const express = require('express');
const cors = require('cors');
const morgan = require('morgan');
const { PrismaClient } = require('@prisma/client');

// Import middleware
const { 
  basicRateLimit, 
  securityHeaders, 
  corsOptions, 
  logRequests, 
  errorHandler 
} = require('./middleware/security');

// Import route modules
const authRoutes = require('./routes/auth');
const userRoutes = require('./routes/users');
const orderRoutes = require('./routes/orders');
const productRoutes = require('./routes/products');
const paymentRoutes = require('./routes/payments');
const reportRoutes = require('./routes/reports');
const analyticsRoutes = require('./routes/analytics');
const integrationRoutes = require('./routes/integrations');
const adminRoutes = require('./routes/admin');
const healthRoutes = require('./routes/health');

const app = express();
const prisma = new PrismaClient();

// Security middleware
app.use(securityHeaders);
app.use(cors(corsOptions));
// Rate limiting disabled
// app.use(basicRateLimit);

// Body parsing middleware
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// Request logging
app.use(morgan('combined'));
app.use(logRequests);

// API routes
app.use('/api/v1/auth', authRoutes);
app.use('/api/v1/users', userRoutes);
app.use('/api/v1/orders', orderRoutes);
app.use('/api/v1/products', productRoutes);
app.use('/api/v1/payments', paymentRoutes);
app.use('/api/v1/reports', reportRoutes);
app.use('/api/v1/analytics', analyticsRoutes);
app.use('/api/v1/integrations', integrationRoutes);
app.use('/api/v1/admin', adminRoutes);
app.use('/api/health', healthRoutes);

// API documentation
app.get('/api/docs', (req, res) => {
  res.json({
    message: 'Enterprise Backend API Documentation',
    version: '1.0.0',
    endpoints: {
      auth: '/api/v1/auth',
      users: '/api/v1/users',
      orders: '/api/v1/orders',
      products: '/api/v1/products',
      payments: '/api/v1/payments',
      reports: '/api/v1/reports',
      analytics: '/api/v1/analytics',
      integrations: '/api/v1/integrations',
      admin: '/api/v1/admin',
      health: '/api/health'
    }
  });
});

// Root endpoint
app.get('/', (req, res) => {
  res.json({
    message: 'Enterprise Backend API',
    version: '1.0.0',
    status: 'running',
    timestamp: new Date().toISOString(),
    documentation: '/api/docs'
  });
});

// 404 handler
app.use('*', (req, res) => {
  res.status(404).json({
    error: 'Not found',
    message: 'The requested endpoint does not exist',
    path: req.originalUrl,
    method: req.method
  });
});

// Error handling middleware
app.use(errorHandler);

const PORT = process.env.PORT || 3000;

// Graceful shutdown
const gracefulShutdown = async (signal) => {
  console.log(`Received ${signal}, shutting down gracefully...`);
  
  try {
    await prisma.$disconnect();
    console.log('Database connection closed');
    process.exit(0);
  } catch (error) {
    console.error('Error during shutdown:', error);
    process.exit(1);
  }
};

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));

app.listen(PORT, () => {
  console.log(`Enterprise Backend API running on port ${PORT}`);
  console.log(`Environment: ${process.env.NODE_ENV || 'development'}`);
  console.log(`API Documentation: http://localhost:${PORT}/api/docs`);
});
