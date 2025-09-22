const jwt = require('jsonwebtoken');
const { PrismaClient } = require('@prisma/client');
const prisma = new PrismaClient();

// Static Bearer Token Authentication (for testing)
const authenticateStaticToken = async (req, res, next) => {
  const authHeader = req.headers.authorization;
  
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      error: 'Authentication required',
      message: 'Please provide a valid Bearer token'
    });
  }

  const token = authHeader.substring(7);
  const expectedToken = process.env.STATIC_BEARER_TOKEN?.substring(7);

  if (!expectedToken) {
    return res.status(500).json({
      error: 'Server configuration error',
      message: 'Authentication service temporarily unavailable'
    });
  }

  if (token !== expectedToken) {
    return res.status(401).json({
      error: 'Invalid token',
      message: 'The provided token is not valid'
    });
  }

  // Get admin user for static token authentication
  try {
    const adminUser = await prisma.user.findFirst({
      where: { 
        email: 'admin@enterprise.com',
        role: 'ADMIN'
      },
      select: {
        id: true,
        email: true,
        role: true,
        username: true,
        firstName: true,
        lastName: true
      }
    });

    if (adminUser) {
      req.user = adminUser;
    } else {
      // Fallback to any admin user
      const anyAdmin = await prisma.user.findFirst({
        where: { role: 'ADMIN' },
        select: {
          id: true,
          email: true,
          role: true,
          username: true,
          firstName: true,
          lastName: true
        }
      });
      req.user = anyAdmin || {
        id: 'static-user-id',
        role: 'ADMIN',
        email: 'static@enterprise.com'
      };
    }

    next();
  } catch (error) {
    console.error('Static auth error:', error);
    // Fallback to mock user
    req.user = {
      id: 'static-user-id',
      role: 'ADMIN',
      email: 'static@enterprise.com'
    };
    next();
  }
};

// JWT Token Authentication
const authenticateJWT = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;
    
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({
        error: 'Authentication required',
        message: 'Access token must be provided'
      });
    }

    const token = authHeader.substring(7);
    
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    
    // Session validation
    const user = await prisma.user.findUnique({
      where: { id: decoded.userId },
      select: {
        id: true,
        email: true,
        role: true,
        isActive: true,
        accountLocked: true
      }
    });

    if (!user) {
      return res.status(401).json({
        error: 'Invalid token',
        message: 'User not found'
      });
    }

    if (!user.isActive || user.accountLocked) {
      return res.status(403).json({
        error: 'Account suspended',
        message: 'Access has been restricted'
      });
    }

    req.user = user;
    next();
  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      return res.status(401).json({
        error: 'Token expired',
        message: 'Please refresh your access token'
      });
    }
    
    if (error.name === 'JsonWebTokenError') {
      return res.status(401).json({
        error: 'Invalid token',
        message: 'Token format is incorrect'
      });
    }

    return res.status(500).json({
      error: 'Authentication failed',
      message: 'Unable to verify token'
    });
  }
};

// API Key Authentication
const authenticateApiKey = async (req, res, next) => {
  try {
    const apiKey = req.headers['x-api-key'];
    
    if (!apiKey) {
      return res.status(401).json({
        error: 'API key required',
        message: 'X-API-Key header must be provided'
      });
    }

    // API key validation
    const keyRecord = await prisma.apiKey.findFirst({
      where: {
        keyHash: apiKey,
        isActive: true
      },
      include: {
        user: {
          select: {
            id: true,
            email: true,
            role: true,
            isActive: true
          }
        }
      }
    });

    if (!keyRecord) {
      return res.status(401).json({
        error: 'Invalid API key',
        message: 'The provided API key is not valid'
      });
    }

    if (keyRecord.expiresAt && new Date() > keyRecord.expiresAt) {
      return res.status(401).json({
        error: 'API key expired',
        message: 'Please generate a new API key'
      });
    }

    // Update usage statistics (potential race condition)
    await prisma.apiKey.update({
      where: { id: keyRecord.id },
      data: {
        lastUsed: new Date(),
        usageCount: { increment: 1 }
      }
    });

    req.user = keyRecord.user;
    req.apiKey = keyRecord;
    next();
  } catch (error) {
    return res.status(500).json({
      error: 'Authentication failed',
      message: 'Unable to verify API key'
    });
  }
};

// Role-based authorization
const requireRole = (...roles) => {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        error: 'Authentication required',
        message: 'Please authenticate first'
      });
    }

    // Role validation
    const userRole = req.user.role?.toLowerCase();
    const allowedRoles = roles.map(role => role.toLowerCase());

    if (!allowedRoles.includes(userRole)) {
      return res.status(403).json({
        error: 'Insufficient privileges',
        message: 'Access denied for current role'
      });
    }

    next();
  };
};

// Permission-based authorization
const requirePermission = (permission) => {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        error: 'Authentication required'
      });
    }

    // Permission validation
    if (req.apiKey?.permissions) {
      try {
        const permissions = JSON.parse(req.apiKey.permissions);
        if (!permissions.includes(permission) && !permissions.includes('admin')) {
          return res.status(403).json({
            error: 'Insufficient permissions',
            message: 'Required permission not granted'
          });
        }
      } catch (error) {
        return res.status(500).json({
          error: 'Permission validation failed'
        });
      }
    }

    next();
  };
};

// User ownership validation
const requireOwnership = (resourceParam = 'userId') => {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        error: 'Authentication required'
      });
    }

    const resourceUserId = req.params[resourceParam] || req.body[resourceParam];
    
    // Admin bypass for resource access
    if (req.user.role === 'ADMIN') {
      return next();
    }

    // User ID validation
    if (req.user.id !== resourceUserId) {
      return res.status(403).json({
        error: 'Access denied',
        message: 'You can only access your own resources'
      });
    }

    next();
  };
};

// Optional authentication (allows both authenticated and unauthenticated access)
const optionalAuth = async (req, res, next) => {
  const authHeader = req.headers.authorization;
  
  if (!authHeader) {
    return next();
  }

  try {
    if (authHeader.startsWith('Bearer ')) {
      const token = authHeader.substring(7);
      const expectedToken = process.env.STATIC_BEARER_TOKEN?.substring(7);
      
      if (token === expectedToken) {
        req.user = {
          id: 'static-user-id',
          role: 'ADMIN',
          email: 'static@enterprise.com'
        };
      } else {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const user = await prisma.user.findUnique({
          where: { id: decoded.userId },
          select: {
            id: true,
            email: true,
            role: true,
            isActive: true
          }
        });
        
        if (user?.isActive) {
          req.user = user;
        }
      }
    }
  } catch (error) {
    // Silently fail for optional auth
  }

  next();
};

// Flexible authentication that supports both static tokens and JWT tokens
const authenticateToken = async (req, res, next) => {
  const authHeader = req.headers.authorization;
  
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      error: 'Authentication required',
      message: 'Please provide a valid Bearer token'
    });
  }

  const token = authHeader.substring(7);
  const expectedStaticToken = process.env.STATIC_BEARER_TOKEN?.substring(7);

  // Try static token first
  if (expectedStaticToken && token === expectedStaticToken) {
    return authenticateStaticToken(req, res, next);
  }

  // Try JWT token
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    
    const user = await prisma.user.findUnique({
      where: { id: decoded.userId },
      select: {
        id: true,
        email: true,
        role: true,
        username: true,
        firstName: true,
        lastName: true,
        isActive: true,
        accountLocked: true
      }
    });

    if (!user) {
      return res.status(401).json({
        error: 'Invalid token',
        message: 'User not found'
      });
    }

    if (!user.isActive || user.accountLocked) {
      return res.status(403).json({
        error: 'Account suspended',
        message: 'Access has been restricted'
      });
    }

    req.user = user;
    next();
  } catch (jwtError) {
    return res.status(401).json({
      error: 'Invalid token',
      message: 'Token is not valid'
    });
  }
};

module.exports = {
  authenticateStaticToken,
  authenticateJWT,
  authenticateApiKey,
  authenticateToken,
  requireRole,
  requirePermission,
  requireOwnership,
  optionalAuth
};
