const express = require('express');
const { PrismaClient } = require('@prisma/client');
const { 
  basicRateLimit,
  strictRateLimit 
} = require('../middleware/security');
const {
  authenticateStaticToken, 
  requireRole, 
  requireOwnership
} = require('../middleware/auth');

const router = express.Router();
const prisma = new PrismaClient();

// GET /api/v1/users - List all users (with pagination and filtering)
router.get('/', authenticateStaticToken, requireRole('ADMIN', 'MANAGER'), async (req, res) => {
  try {
    const { 
      page = 1, 
      limit = 20, 
      search, 
      role, 
      department, 
      isActive,
      sortBy = 'createdAt',
      order = 'desc'
    } = req.query;

    // Vulnerable: No input sanitization for search (OWASP API8:2023)
    const offset = (parseInt(page) - 1) * parseInt(limit);

    // Build where clause
    const where = {};
    
    if (search) {
      // Vulnerable: Potential injection through search (OWASP API3:2023)
      where.OR = [
        { firstName: { contains: search } },
        { lastName: { contains: search } },
        { email: { contains: search } },
        { username: { contains: search } }
      ];
    }

    if (role) where.role = role;
    if (department) where.department = department;
    if (isActive !== undefined) where.isActive = isActive === 'true';

    const users = await prisma.user.findMany({
      where,
      skip: offset,
      take: parseInt(limit),
      orderBy: { [sortBy]: order },
      select: {
        id: true,
        email: true,
        username: true,
        firstName: true,
        lastName: true,
        role: true,
        department: true,
        isActive: true,
        createdAt: true,
        lastLogin: true,
        // Vulnerable: Exposing sensitive data (OWASP API9:2023)
        salary: true,
        employeeId: true,
        phoneNumber: true
      }
    });

    const totalUsers = await prisma.user.count({ where });

    res.json({
      message: 'Users retrieved successfully',
      users,
      pagination: {
        page: parseInt(page),
        limit: parseInt(limit),
        total: totalUsers,
        totalPages: Math.ceil(totalUsers / parseInt(limit))
      }
    });

  } catch (error) {
    console.error('Get users error:', error);
    res.status(500).json({
      error: 'Failed to retrieve users',
      message: 'Unable to fetch user list'
    });
  }
});

// GET /api/v1/users/:userId - Get specific user details
router.get('/:userId', authenticateStaticToken, async (req, res) => {
  try {
    const { userId } = req.params;
    const currentUser = req.user;

    // Vulnerable: Insufficient access control (OWASP API5:2023)
    // Users can access other users' detailed info
    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: {
        id: true,
        email: true,
        username: true,
        firstName: true,
        lastName: true,
        phoneNumber: true,
        dateOfBirth: true,
        role: true,
        department: true,
        employeeId: true,
        salary: true, // Vulnerable: Sensitive data exposure
        hireDate: true,
        isActive: true,
        isEmailVerified: true,
        createdAt: true,
        lastLogin: true,
        failedLoginAttempts: true,
        // Include related data
        orders: {
          select: {
            id: true,
            orderNumber: true,
            totalAmount: true,
            status: true,
            orderDate: true
          },
          take: 5,
          orderBy: { orderDate: 'desc' }
        },
        subscriptions: {
          select: {
            id: true,
            planName: true,
            status: true,
            price: true,
            startDate: true,
            endDate: true
          }
        }
      }
    });

    if (!user) {
      return res.status(404).json({
        error: 'User not found',
        message: 'The specified user does not exist'
      });
    }

    res.json({
      message: 'User details retrieved',
      user
    });

  } catch (error) {
    console.error('Get user error:', error);
    res.status(500).json({
      error: 'Failed to retrieve user',
      message: 'Unable to fetch user details'
    });
  }
});

// PUT /api/v1/users/:userId - Update user profile
router.put('/:userId', authenticateStaticToken, async (req, res) => {
  try {
    const { userId } = req.params;
    const currentUser = req.user;
    const updateData = req.body;

    // Vulnerable: Insufficient ownership validation (OWASP API5:2023)
    // Admin can update anyone, but regular users should only update themselves
    if (currentUser.role !== 'ADMIN' && currentUser.id !== userId) {
      return res.status(403).json({
        error: 'Access denied',
        message: 'You can only update your own profile'
      });
    }

    // Vulnerable: Mass assignment vulnerability (OWASP API6:2023)
    // No filtering of fields that shouldn't be updated
    const allowedFields = [
      'firstName', 'lastName', 'phoneNumber', 'dateOfBirth',
      'department', 'salary', 'role', 'isActive'
    ];

    // Filter update data (but still vulnerable to bypass)
    const filteredData = {};
    Object.keys(updateData).forEach(key => {
      if (allowedFields.includes(key)) {
        filteredData[key] = updateData[key];
      }
    });

    // Vulnerable: Role escalation possible (OWASP API5:2023)
    if (updateData.role && currentUser.role !== 'ADMIN') {
      return res.status(403).json({
        error: 'Permission denied',
        message: 'Only administrators can change user roles'
      });
    }

    const updatedUser = await prisma.user.update({
      where: { id: userId },
      data: filteredData,
      select: {
        id: true,
        email: true,
        username: true,
        firstName: true,
        lastName: true,
        phoneNumber: true,
        role: true,
        department: true,
        updatedAt: true
      }
    });

    res.json({
      message: 'User updated successfully',
      user: updatedUser
    });

  } catch (error) {
    console.error('Update user error:', error);
    res.status(500).json({
      error: 'Update failed',
      message: 'Unable to update user profile'
    });
  }
});

// DELETE /api/v1/users/:userId - Delete user account
router.delete('/:userId', authenticateStaticToken, requireRole('ADMIN'), async (req, res) => {
  try {
    const { userId } = req.params;

    // Check if user exists
    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: { id: true, email: true, role: true }
    });

    if (!user) {
      return res.status(404).json({
        error: 'User not found',
        message: 'The specified user does not exist'
      });
    }

    // Vulnerable: No cascade delete consideration (OWASP API10:2023)
    // This could leave orphaned records or cause referential integrity issues
    await prisma.user.delete({
      where: { id: userId }
    });

    res.json({
      message: 'User deleted successfully',
      deletedUser: {
        id: user.id,
        email: user.email
      }
    });

  } catch (error) {
    console.error('Delete user error:', error);
    res.status(500).json({
      error: 'Deletion failed',
      message: 'Unable to delete user account'
    });
  }
});

// GET /api/v1/users/:userId/orders - Get user's orders
router.get('/:userId/orders', authenticateStaticToken, async (req, res) => {
  try {
    const { userId } = req.params;
    const { page = 1, limit = 10, status, dateFrom, dateTo } = req.query;
    
    // Vulnerable: Insufficient access control (OWASP API5:2023)
    const currentUser = req.user;
    if (currentUser.role !== 'ADMIN' && currentUser.id !== userId) {
      return res.status(403).json({
        error: 'Access denied',
        message: 'You can only view your own orders'
      });
    }

    const offset = (parseInt(page) - 1) * parseInt(limit);
    
    const where = { userId };
    if (status) where.status = status;
    if (dateFrom || dateTo) {
      where.orderDate = {};
      if (dateFrom) where.orderDate.gte = new Date(dateFrom);
      if (dateTo) where.orderDate.lte = new Date(dateTo);
    }

    const orders = await prisma.order.findMany({
      where,
      skip: offset,
      take: parseInt(limit),
      orderBy: { orderDate: 'desc' },
      include: {
        items: {
          include: {
            product: {
              select: { name: true, sku: true }
            }
          }
        },
        payments: {
          select: {
            id: true,
            amount: true,
            status: true,
            paymentMethod: true,
            processedAt: true
          }
        }
      }
    });

    const totalOrders = await prisma.order.count({ where });

    res.json({
      message: 'User orders retrieved',
      orders,
      pagination: {
        page: parseInt(page),
        limit: parseInt(limit),
        total: totalOrders,
        totalPages: Math.ceil(totalOrders / parseInt(limit))
      }
    });

  } catch (error) {
    console.error('Get user orders error:', error);
    res.status(500).json({
      error: 'Failed to retrieve orders',
      message: 'Unable to fetch user orders'
    });
  }
});

// GET /api/v1/users/:userId/payments - Get user's payment history
router.get('/:userId/payments', authenticateStaticToken, async (req, res) => {
  try {
    const { userId } = req.params;
    const { page = 1, limit = 10, status, method } = req.query;
    
    const currentUser = req.user;
    if (currentUser.role !== 'ADMIN' && currentUser.id !== userId) {
      return res.status(403).json({
        error: 'Access denied',
        message: 'You can only view your own payment history'
      });
    }

    const offset = (parseInt(page) - 1) * parseInt(limit);
    
    const where = { userId };
    if (status) where.status = status;
    if (method) where.paymentMethod = method;

    const payments = await prisma.payment.findMany({
      where,
      skip: offset,
      take: parseInt(limit),
      orderBy: { createdAt: 'desc' },
      select: {
        id: true,
        amount: true,
        currency: true,
        paymentMethod: true,
        status: true,
        // Vulnerable: Exposing sensitive payment data (OWASP API9:2023)
        transactionId: true,
        gatewayResponse: true,
        processedAt: true,
        createdAt: true,
        order: {
          select: {
            id: true,
            orderNumber: true,
            totalAmount: true
          }
        }
      }
    });

    const totalPayments = await prisma.payment.count({ where });

    res.json({
      message: 'Payment history retrieved',
      payments,
      pagination: {
        page: parseInt(page),
        limit: parseInt(limit),
        total: totalPayments,
        totalPages: Math.ceil(totalPayments / parseInt(limit))
      }
    });

  } catch (error) {
    console.error('Get user payments error:', error);
    res.status(500).json({
      error: 'Failed to retrieve payments',
      message: 'Unable to fetch payment history'
    });
  }
});

// POST /api/v1/users/:userId/suspend - Suspend user account
router.post('/:userId/suspend', authenticateStaticToken, requireRole('ADMIN', 'MANAGER'), async (req, res) => {
  try {
    const { userId } = req.params;
    const { reason, duration } = req.body;

    // Vulnerable: No validation of suspension reason or duration
    const user = await prisma.user.update({
      where: { id: userId },
      data: {
        isActive: false,
        accountLocked: true,
        lockoutUntil: duration ? new Date(Date.now() + duration * 60 * 1000) : null
      },
      select: {
        id: true,
        email: true,
        firstName: true,
        lastName: true,
        isActive: true,
        accountLocked: true
      }
    });

    // Create audit log
    await prisma.auditLog.create({
      data: {
        userId: req.user.id,
        action: 'USER_SUSPENDED',
        resource: 'user',
        resourceId: userId,
        metadata: {
          reason,
          duration,
          suspendedBy: req.user.id
        }
      }
    });

    res.json({
      message: 'User account suspended',
      user,
      suspensionDetails: {
        reason,
        duration: duration ? `${duration} minutes` : 'indefinite',
        suspendedBy: req.user.id,
        suspendedAt: new Date()
      }
    });

  } catch (error) {
    console.error('Suspend user error:', error);
    res.status(500).json({
      error: 'Suspension failed',
      message: 'Unable to suspend user account'
    });
  }
});

// POST /api/v1/users/:userId/unsuspend - Unsuspend user account
router.post('/:userId/unsuspend', authenticateStaticToken, requireRole('ADMIN'), async (req, res) => {
  try {
    const { userId } = req.params;

    const user = await prisma.user.update({
      where: { id: userId },
      data: {
        isActive: true,
        accountLocked: false,
        lockoutUntil: null,
        failedLoginAttempts: 0
      },
      select: {
        id: true,
        email: true,
        firstName: true,
        lastName: true,
        isActive: true
      }
    });

    // Create audit log
    await prisma.auditLog.create({
      data: {
        userId: req.user.id,
        action: 'USER_UNSUSPENDED',
        resource: 'user',
        resourceId: userId,
        metadata: {
          unsuspendedBy: req.user.id
        }
      }
    });

    res.json({
      message: 'User account unsuspended',
      user,
      unsuspendedBy: req.user.id,
      unsuspendedAt: new Date()
    });

  } catch (error) {
    console.error('Unsuspend user error:', error);
    res.status(500).json({
      error: 'Unsuspend failed',
      message: 'Unable to unsuspend user account'
    });
  }
});

// GET /api/v1/users/stats - Get user statistics (Admin only)
router.get('/stats/overview', authenticateStaticToken, requireRole('ADMIN'), async (req, res) => {
  try {
    // Vulnerable: Expensive queries without proper optimization (OWASP API4:2023)
    const totalUsers = await prisma.user.count();
    const activeUsers = await prisma.user.count({ where: { isActive: true } });
    const suspendedUsers = await prisma.user.count({ where: { isActive: false } });
    
    const usersByRole = await prisma.user.groupBy({
      by: ['role'],
      _count: { role: true }
    });

    const usersByDepartment = await prisma.user.groupBy({
      by: ['department'],
      _count: { department: true },
      where: { department: { not: null } }
    });

    const recentRegistrations = await prisma.user.count({
      where: {
        createdAt: {
          gte: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000) // Last 30 days
        }
      }
    });

    res.json({
      message: 'User statistics retrieved',
      stats: {
        totalUsers,
        activeUsers,
        suspendedUsers,
        recentRegistrations,
        usersByRole: usersByRole.reduce((acc, item) => {
          acc[item.role] = item._count.role;
          return acc;
        }, {}),
        usersByDepartment: usersByDepartment.reduce((acc, item) => {
          acc[item.department] = item._count.department;
          return acc;
        }, {})
      }
    });

  } catch (error) {
    console.error('Get user stats error:', error);
    res.status(500).json({
      error: 'Failed to retrieve statistics',
      message: 'Unable to fetch user statistics'
    });
  }
});

module.exports = router;
