const express = require('express');
const { PrismaClient } = require('@prisma/client');
const { authenticateToken, requireRole } = require('../middleware/auth');

const router = express.Router();
const prisma = new PrismaClient();

// GET /api/v1/admin/users - Get all users with admin details
router.get('/users', authenticateToken, requireRole('ADMIN'), async (req, res) => {
  try {
    const { page = 1, limit = 20, search, role, department } = req.query;
    const offset = (parseInt(page) - 1) * parseInt(limit);
    
    const where = {};
    if (search) {
      where.OR = [
        { username: { contains: search } },
        { email: { contains: search } },
        { firstName: { contains: search } },
        { lastName: { contains: search } }
      ];
    }
    if (role) where.role = role;
    if (department) where.department = department;
    
    const users = await prisma.user.findMany({
      where,
      skip: offset,
      take: parseInt(limit),
      select: {
        id: true,
        username: true,
        email: true,
        firstName: true,
        lastName: true,
        role: true,
        department: true,
        isActive: true,
        accountLocked: true,
        lastLogin: true,
        failedLoginAttempts: true,
        createdAt: true,
        updatedAt: true
      },
      orderBy: { createdAt: 'desc' }
    });
    
    const total = await prisma.user.count({ where });
    
    res.json({
      message: 'Users retrieved successfully',
      users,
      pagination: {
        page: parseInt(page),
        limit: parseInt(limit),
        total,
        totalPages: Math.ceil(total / parseInt(limit))
      }
    });
  } catch (error) {
    console.error('Admin get users error:', error);
    res.status(500).json({
      error: 'Failed to retrieve users',
      message: 'Unable to fetch user data'
    });
  }
});

// GET /api/v1/admin/audit-logs - Get audit logs
router.get('/audit-logs', authenticateToken, requireRole('ADMIN'), async (req, res) => {
  try {
    const { page = 1, limit = 50, action, resource, userId, startDate, endDate } = req.query;
    const offset = (parseInt(page) - 1) * parseInt(limit);
    
    const where = {};
    if (action) where.action = action;
    if (resource) where.resource = resource;
    if (userId) where.userId = userId;
    if (startDate || endDate) {
      where.timestamp = {};
      if (startDate) where.timestamp.gte = new Date(startDate);
      if (endDate) where.timestamp.lte = new Date(endDate);
    }
    
    const auditLogs = await prisma.auditLog.findMany({
      where,
      skip: offset,
      take: parseInt(limit),
      include: {
        user: {
          select: {
            username: true,
            email: true
          }
        }
      },
      orderBy: { timestamp: 'desc' }
    });
    
    const total = await prisma.auditLog.count({ where });
    
    res.json({
      message: 'Audit logs retrieved successfully',
      auditLogs,
      pagination: {
        page: parseInt(page),
        limit: parseInt(limit),
        total,
        totalPages: Math.ceil(total / parseInt(limit))
      }
    });
  } catch (error) {
    console.error('Admin get audit logs error:', error);
    res.status(500).json({
      error: 'Failed to retrieve audit logs',
      message: 'Unable to fetch audit log data'
    });
  }
});

// GET /api/v1/admin/system-stats - Get system statistics
router.get('/system-stats', authenticateToken, requireRole('ADMIN'), async (req, res) => {
  try {
    const stats = {
      users: {
        total: await prisma.user.count(),
        active: await prisma.user.count({ where: { isActive: true } }),
        admins: await prisma.user.count({ where: { role: 'ADMIN' } }),
        managers: await prisma.user.count({ where: { role: 'MANAGER' } }),
        regular: await prisma.user.count({ where: { role: 'USER' } })
      },
      orders: {
        total: await prisma.order.count(),
        pending: await prisma.order.count({ where: { status: 'PENDING' } }),
        completed: await prisma.order.count({ where: { status: 'DELIVERED' } })
      },
      products: {
        total: await prisma.product.count(),
        active: await prisma.product.count({ where: { isActive: true } }),
        outOfStock: await prisma.product.count({ where: { stockQuantity: 0 } })
      },
      system: {
        uptime: process.uptime(),
        memory: {
          used: Math.round(process.memoryUsage().heapUsed / 1024 / 1024 * 100) / 100,
          total: Math.round(process.memoryUsage().heapTotal / 1024 / 1024 * 100) / 100
        },
        lastBackup: null, // Would be implemented with actual backup system
        environment: process.env.NODE_ENV || 'development'
      }
    };
    
    res.json({
      message: 'System statistics retrieved successfully',
      stats,
      timestamp: new Date()
    });
  } catch (error) {
    console.error('Admin get system stats error:', error);
    res.status(500).json({
      error: 'Failed to retrieve system stats',
      message: 'Unable to fetch system statistics'
    });
  }
});

// POST /api/v1/admin/maintenance - Trigger maintenance operations
router.post('/maintenance', authenticateToken, requireRole('ADMIN'), async (req, res) => {
  try {
    const { operation } = req.body;
    
    const allowedOperations = ['cleanup', 'optimize', 'backup', 'restart'];
    
    if (!operation || !allowedOperations.includes(operation)) {
      return res.status(400).json({
        error: 'Invalid operation',
        message: 'Allowed operations: ' + allowedOperations.join(', ')
      });
    }
    
    // Simulate maintenance operations
    const results = {
      cleanup: 'Database cleanup completed',
      optimize: 'Database optimization completed', 
      backup: 'System backup initiated',
      restart: 'System restart scheduled'
    };
    
    // In a real system, these would trigger actual maintenance tasks
    res.json({
      message: 'Maintenance operation completed',
      operation,
      result: results[operation],
      timestamp: new Date()
    });
  } catch (error) {
    console.error('Admin maintenance error:', error);
    res.status(500).json({
      error: 'Maintenance operation failed',
      message: 'Unable to complete maintenance operation'
    });
  }
});

module.exports = router;
