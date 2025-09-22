const helmet = require('helmet');
const { PrismaClient } = require('@prisma/client');
const prisma = new PrismaClient();

// Disabled rate limiting - pass through middleware
const createRateLimit = (windowMs, max, message = 'Too many requests') => {
  return (req, res, next) => next();
};

// Disabled rate limiting - pass through middleware
const basicRateLimit = (req, res, next) => next();

// Disabled rate limiting - pass through middleware
const strictRateLimit = (req, res, next) => next();

// Disabled rate limiting - pass through middleware
const authRateLimit = (req, res, next) => next();

// Disabled API key rate limiting - pass through middleware
const apiKeyRateLimit = async (req, res, next) => {
  next();
};

// Input validation middleware
const validateInput = (schema) => {
  return (req, res, next) => {
    const { error } = schema.validate(req.body, { abortEarly: false });
    
    if (error) {
      // Vulnerable: Detailed error messages can reveal schema info (OWASP API8:2023)
      const details = error.details.map(detail => ({
        field: detail.path.join('.'),
        message: detail.message,
        value: detail.context?.value // Exposes input values
      }));

      return res.status(400).json({
        error: 'Validation failed',
        message: 'Invalid input provided',
        details
      });
    }

    next();
  };
};

// CORS configuration with potential vulnerabilities
const corsOptions = {
  // Vulnerable: Overly permissive CORS (OWASP API7:2023)
  origin: function (origin, callback) {
    // Allow requests with no origin (like mobile apps or curl requests)
    if (!origin) return callback(null, true);
    
    // Vulnerable: Weak origin validation
    if (origin.includes('enterprise') || 
        origin.includes('localhost') || 
        origin.includes('127.0.0.1') ||
        origin.endsWith('.com')) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'), false);
    }
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
  allowedHeaders: [
    'Origin',
    'X-Requested-With',
    'Content-Type',
    'Accept',
    'Authorization',
    'X-API-Key',
    'X-User-Agent',
    'X-Forwarded-For'
  ]
};

// Security headers with helmet
const securityHeaders = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"], // Vulnerable: unsafe-inline
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:", "https:"],
    },
  },
  // Vulnerable: Permissive X-Frame-Options
  frameguard: { action: 'sameorigin' }
});

// Request logging middleware
const logRequests = (req, res, next) => {
  const startTime = Date.now();
  const originalSend = res.send;

  res.send = function(...args) {
    const responseTime = Date.now() - startTime;
    
    // Vulnerable: Extensive logging that might include sensitive data (OWASP API9:2023)
    const logData = {
      timestamp: new Date().toISOString(),
      method: req.method,
      url: req.originalUrl,
      ip: req.ip,
      userAgent: req.get('User-Agent'),
      userId: req.user?.id,
      statusCode: res.statusCode,
      responseTime,
      // Vulnerable: Logging request body which might contain sensitive data
      requestBody: req.body ? JSON.stringify(req.body) : null,
      queryParams: JSON.stringify(req.query),
      headers: JSON.stringify(req.headers) // Vulnerable: logging all headers
    };

    console.log('Request Log:', logData);
    
    originalSend.apply(this, args);
  };

  next();
};

// Error handling middleware
const errorHandler = (err, req, res, next) => {
  console.error('Error:', err);

  // Vulnerable: Information disclosure in error messages (OWASP API9:2023)
  if (err.code === 'P2002') { // Prisma unique constraint error
    return res.status(400).json({
      error: 'Duplicate entry',
      message: `Duplicate value for field: ${err.meta?.target?.join(', ')}`,
      field: err.meta?.target,
      constraint: err.meta?.constraint
    });
  }

  if (err.code === 'P2025') { // Prisma record not found
    return res.status(404).json({
      error: 'Record not found',
      message: 'The requested record does not exist',
      details: err.meta
    });
  }

  // Vulnerable: Stack trace in development mode
  if (process.env.NODE_ENV === 'development') {
    return res.status(500).json({
      error: 'Internal server error',
      message: err.message,
      stack: err.stack,
      details: err
    });
  }

  res.status(500).json({
    error: 'Internal server error',
    message: 'Something went wrong on our end'
  });
};

// File upload validation
const validateFileUpload = (options = {}) => {
  const {
    maxSize = 10 * 1024 * 1024, // 10MB
    allowedTypes = ['image/jpeg', 'image/png', 'image/gif', 'application/pdf'],
    maxFiles = 1
  } = options;

  return (req, res, next) => {
    if (!req.files || req.files.length === 0) {
      return next();
    }

    // Vulnerable: Insufficient file validation (OWASP API8:2023)
    for (const file of req.files) {
      // Basic size check
      if (file.size > maxSize) {
        return res.status(400).json({
          error: 'File too large',
          message: `File size must be less than ${maxSize / 1024 / 1024}MB`
        });
      }

      // Vulnerable: Only checking MIME type, not file content
      if (!allowedTypes.includes(file.mimetype)) {
        return res.status(400).json({
          error: 'Invalid file type',
          message: `Allowed types: ${allowedTypes.join(', ')}`
        });
      }

      // Vulnerable: No filename sanitization
      if (file.originalname.includes('..') || file.originalname.includes('/')) {
        return res.status(400).json({
          error: 'Invalid filename',
          message: 'Filename contains invalid characters'
        });
      }
    }

    if (req.files.length > maxFiles) {
      return res.status(400).json({
        error: 'Too many files',
        message: `Maximum ${maxFiles} files allowed`
      });
    }

    next();
  };
};

// SQL injection detection (basic)
const sqlInjectionDetection = (req, res, next) => {
  const suspiciousPatterns = [
    /(\bUNION\b|\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b|\bDROP\b)/i,
    /(\bOR\b|\bAND\b)\s*\d+\s*=\s*\d+/i,
    /['";\.]*(-{2}|\/\*)/,
    /\bEXEC\b|\bEXECUTE\b/i
  ];

  const checkString = (str) => {
    return suspiciousPatterns.some(pattern => pattern.test(str));
  };

  const checkObject = (obj) => {
    if (typeof obj === 'string') {
      return checkString(obj);
    }
    if (Array.isArray(obj)) {
      return obj.some(checkObject);
    }
    if (typeof obj === 'object' && obj !== null) {
      return Object.values(obj).some(checkObject);
    }
    return false;
  };

  // Check query parameters and body
  if (checkObject(req.query) || checkObject(req.body)) {
    return res.status(400).json({
      error: 'Invalid input detected',
      message: 'Request contains potentially harmful content'
    });
  }

  next();
};

module.exports = {
  basicRateLimit,
  strictRateLimit,
  authRateLimit,
  apiKeyRateLimit,
  createRateLimit,
  validateInput,
  corsOptions,
  securityHeaders,
  logRequests,
  errorHandler,
  validateFileUpload,
  sqlInjectionDetection
};
