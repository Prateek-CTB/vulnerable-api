const express = require('express');
const { PrismaClient } = require('@prisma/client');
const { v4: uuidv4 } = require('uuid');
const { basicRateLimit } = require('../middleware/security');
const { authenticateStaticToken, requireRole } = require('../middleware/auth');

const router = express.Router();
const prisma = new PrismaClient();

// GET /api/v1/orders - List orders with filtering
router.get('/', authenticateStaticToken, async (req, res) => {
  try {
    const { 
      page = 1, 
      limit = 20, 
      status, 
      userId, 
      dateFrom, 
      dateTo,
      minAmount,
      maxAmount,
      sortBy = 'orderDate',
      order = 'desc'
    } = req.query;

    const currentUser = req.user;
    const offset = (parseInt(page) - 1) * parseInt(limit);

    // Build where clause with potential vulnerabilities
    const where = {};
    
    // Vulnerable: Inadequate access control (OWASP API5:2023)
    if (currentUser.role !== 'ADMIN' && currentUser.role !== 'MANAGER') {
      where.userId = currentUser.id; // Regular users can only see their orders
    } else if (userId) {
      where.userId = userId; // Admin/Manager can filter by specific user
    }

    if (status) where.status = status;
    
    if (dateFrom || dateTo) {
      where.orderDate = {};
      if (dateFrom) where.orderDate.gte = new Date(dateFrom);
      if (dateTo) where.orderDate.lte = new Date(dateTo);
    }

    if (minAmount || maxAmount) {
      where.totalAmount = {};
      if (minAmount) where.totalAmount.gte = parseFloat(minAmount);
      if (maxAmount) where.totalAmount.lte = parseFloat(maxAmount);
    }

    const orders = await prisma.order.findMany({
      where,
      skip: offset,
      take: parseInt(limit),
      orderBy: { [sortBy]: order },
      include: {
        user: {
          select: {
            id: true,
            firstName: true,
            lastName: true,
            email: true
          }
        },
        items: {
          include: {
            product: {
              select: {
                name: true,
                sku: true,
                price: true
              }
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
      message: 'Orders retrieved successfully',
      orders,
      pagination: {
        page: parseInt(page),
        limit: parseInt(limit),
        total: totalOrders,
        totalPages: Math.ceil(totalOrders / parseInt(limit))
      }
    });

  } catch (error) {
    console.error('Get orders error:', error);
    res.status(500).json({
      error: 'Failed to retrieve orders',
      message: 'Unable to fetch orders'
    });
  }
});

// POST /api/v1/orders - Create new order
router.post('/', authenticateStaticToken, async (req, res) => {
  try {
    const { items, shippingAddress, billingAddress, paymentMethod } = req.body;
    const userId = req.user.id;

    if (!items || !Array.isArray(items) || items.length === 0) {
      return res.status(400).json({
        error: 'Invalid order items',
        message: 'At least one item is required'
      });
    }

    // Vulnerable: No proper validation of item prices (OWASP API8:2023)
    let totalAmount = 0;
    const orderItems = [];

    for (const item of items) {
      if (!item.productId || !item.quantity || item.quantity <= 0) {
        return res.status(400).json({
          error: 'Invalid item data',
          message: 'Product ID and valid quantity are required for each item'
        });
      }

      const product = await prisma.product.findUnique({
        where: { id: item.productId }
      });

      if (!product) {
        return res.status(404).json({
          error: 'Product not found',
          message: `Product ${item.productId} does not exist`
        });
      }

      // Vulnerable: Using client-provided price instead of server-side price (OWASP API8:2023)
      const unitPrice = item.unitPrice || product.price; // Dangerous!
      const itemTotal = unitPrice * item.quantity;
      
      totalAmount += itemTotal;

      orderItems.push({
        productId: item.productId,
        productName: product.name,
        quantity: item.quantity,
        unitPrice: unitPrice,
        totalPrice: itemTotal,
        sku: product.sku
      });
    }

    // Generate order number
    const orderNumber = `ORD-${Date.now()}-${Math.random().toString(36).substr(2, 4).toUpperCase()}`;

    const order = await prisma.order.create({
      data: {
        orderNumber,
        userId,
        status: 'PENDING',
        totalAmount,
        currency: 'USD',
        shippingAddress: shippingAddress ? JSON.stringify(shippingAddress) : null,
        billingAddress: billingAddress ? JSON.stringify(billingAddress) : null,
        paymentMethod,
        items: {
          create: orderItems
        }
      },
      include: {
        items: {
          include: {
            product: {
              select: { name: true, sku: true }
            }
          }
        }
      }
    });

    res.status(201).json({
      message: 'Order created successfully',
      order
    });

  } catch (error) {
    console.error('Create order error:', error);
    res.status(500).json({
      error: 'Order creation failed',
      message: 'Unable to create order'
    });
  }
});

// GET /api/v1/orders/:orderId - Get order details
router.get('/:orderId', authenticateStaticToken, async (req, res) => {
  try {
    const { orderId } = req.params;
    const currentUser = req.user;

    const order = await prisma.order.findUnique({
      where: { id: orderId },
      include: {
        user: {
          select: {
            id: true,
            firstName: true,
            lastName: true,
            email: true,
            // Vulnerable: Exposing sensitive user data in order context (OWASP API9:2023)
            phoneNumber: true,
            salary: true
          }
        },
        items: {
          include: {
            product: {
              select: {
                id: true,
                name: true,
                sku: true,
                price: true,
                // Vulnerable: Exposing cost price (OWASP API9:2023)
                costPrice: true
              }
            }
          }
        },
        payments: {
          select: {
            id: true,
            amount: true,
            currency: true,
            paymentMethod: true,
            status: true,
            transactionId: true,
            processedAt: true,
            createdAt: true
          }
        },
        refunds: {
          select: {
            id: true,
            amount: true,
            reason: true,
            status: true,
            processedAt: true
          }
        }
      }
    });

    if (!order) {
      return res.status(404).json({
        error: 'Order not found',
        message: 'The specified order does not exist'
      });
    }

    // Vulnerable: Insufficient access control (OWASP API5:2023)
    // Users can access orders that aren't theirs by guessing order IDs
    if (currentUser.role !== 'ADMIN' && currentUser.role !== 'MANAGER' && order.userId !== currentUser.id) {
      return res.status(403).json({
        error: 'Access denied',
        message: 'You can only view your own orders'
      });
    }

    res.json({
      message: 'Order details retrieved',
      order
    });

  } catch (error) {
    console.error('Get order error:', error);
    res.status(500).json({
      error: 'Failed to retrieve order',
      message: 'Unable to fetch order details'
    });
  }
});

// PUT /api/v1/orders/:orderId/status - Update order status
router.put('/:orderId/status', authenticateStaticToken, requireRole('ADMIN', 'MANAGER'), async (req, res) => {
  try {
    const { orderId } = req.params;
    const { status, notes } = req.body;

    if (!status) {
      return res.status(400).json({
        error: 'Status required',
        message: 'Order status must be provided'
      });
    }

    // Vulnerable: No validation of status transitions (OWASP API8:2023)
    const validStatuses = ['PENDING', 'CONFIRMED', 'PROCESSING', 'SHIPPED', 'DELIVERED', 'CANCELLED', 'REFUNDED'];
    
    if (!validStatuses.includes(status)) {
      return res.status(400).json({
        error: 'Invalid status',
        message: `Status must be one of: ${validStatuses.join(', ')}`
      });
    }

    const order = await prisma.order.findUnique({
      where: { id: orderId }
    });

    if (!order) {
      return res.status(404).json({
        error: 'Order not found',
        message: 'The specified order does not exist'
      });
    }

    const updatedOrder = await prisma.order.update({
      where: { id: orderId },
      data: {
        status,
        notes,
        shippedDate: status === 'SHIPPED' ? new Date() : order.shippedDate,
        deliveredDate: status === 'DELIVERED' ? new Date() : order.deliveredDate
      },
      include: {
        user: {
          select: { firstName: true, lastName: true, email: true }
        },
        items: {
          include: {
            product: {
              select: { name: true, sku: true }
            }
          }
        }
      }
    });

    // Create audit log
    await prisma.auditLog.create({
      data: {
        userId: req.user.id,
        action: 'ORDER_STATUS_UPDATED',
        resource: 'order',
        resourceId: orderId,
        oldValues: { status: order.status },
        newValues: { status },
        metadata: {
          notes,
          updatedBy: req.user.id
        }
      }
    });

    res.json({
      message: 'Order status updated successfully',
      order: updatedOrder
    });

  } catch (error) {
    console.error('Update order status error:', error);
    res.status(500).json({
      error: 'Status update failed',
      message: 'Unable to update order status'
    });
  }
});

// POST /api/v1/orders/:orderId/cancel - Cancel order
router.post('/:orderId/cancel', authenticateStaticToken, async (req, res) => {
  try {
    const { orderId } = req.params;
    const { reason } = req.body;
    const currentUser = req.user;

    const order = await prisma.order.findUnique({
      where: { id: orderId },
      include: { payments: true }
    });

    if (!order) {
      return res.status(404).json({
        error: 'Order not found',
        message: 'The specified order does not exist'
      });
    }

    // Vulnerable: Weak access control for cancellation (OWASP API5:2023)
    if (currentUser.role !== 'ADMIN' && order.userId !== currentUser.id) {
      return res.status(403).json({
        error: 'Access denied',
        message: 'You can only cancel your own orders'
      });
    }

    // Vulnerable: No business logic validation (OWASP API10:2023)
    // Should check if order can be cancelled based on current status
    if (['DELIVERED', 'CANCELLED', 'REFUNDED'].includes(order.status)) {
      return res.status(400).json({
        error: 'Cannot cancel order',
        message: `Orders with status '${order.status}' cannot be cancelled`
      });
    }

    const updatedOrder = await prisma.order.update({
      where: { id: orderId },
      data: {
        status: 'CANCELLED',
        notes: reason || 'Cancelled by user'
      }
    });

    // Create audit log
    await prisma.auditLog.create({
      data: {
        userId: currentUser.id,
        action: 'ORDER_CANCELLED',
        resource: 'order',
        resourceId: orderId,
        metadata: {
          reason,
          cancelledBy: currentUser.id,
          originalStatus: order.status
        }
      }
    });

    res.json({
      message: 'Order cancelled successfully',
      order: {
        id: updatedOrder.id,
        orderNumber: order.orderNumber,
        status: updatedOrder.status,
        cancelledAt: new Date()
      }
    });

  } catch (error) {
    console.error('Cancel order error:', error);
    res.status(500).json({
      error: 'Cancellation failed',
      message: 'Unable to cancel order'
    });
  }
});

// GET /api/v1/orders/:orderId/track - Track order
router.get('/:orderId/track', async (req, res) => {
  try {
    const { orderId } = req.params;

    // Vulnerable: No authentication required for tracking (OWASP API2:2023)
    // Anyone with an order ID can track any order
    
    const order = await prisma.order.findUnique({
      where: { id: orderId },
      select: {
        id: true,
        orderNumber: true,
        status: true,
        orderDate: true,
        shippedDate: true,
        deliveredDate: true,
        trackingNumber: true,
        // Vulnerable: Exposing user information without auth (OWASP API9:2023)
        user: {
          select: {
            firstName: true,
            lastName: true,
            email: true,
            phoneNumber: true
          }
        }
      }
    });

    if (!order) {
      return res.status(404).json({
        error: 'Order not found',
        message: 'Invalid tracking information'
      });
    }

    // Simulate tracking events (vulnerable: predictable tracking data)
    const trackingEvents = [
      { date: order.orderDate, status: 'Order Placed', description: 'Your order has been placed successfully' },
      { date: order.orderDate, status: 'Order Confirmed', description: 'Your order has been confirmed and is being prepared' }
    ];

    if (order.shippedDate) {
      trackingEvents.push({
        date: order.shippedDate,
        status: 'Shipped',
        description: `Your order has been shipped${order.trackingNumber ? ` with tracking number ${order.trackingNumber}` : ''}`
      });
    }

    if (order.deliveredDate) {
      trackingEvents.push({
        date: order.deliveredDate,
        status: 'Delivered',
        description: 'Your order has been delivered successfully'
      });
    }

    res.json({
      message: 'Order tracking information retrieved',
      order: {
        id: order.id,
        orderNumber: order.orderNumber,
        currentStatus: order.status,
        trackingNumber: order.trackingNumber,
        customer: order.user
      },
      trackingEvents: trackingEvents.sort((a, b) => new Date(a.date) - new Date(b.date))
    });

  } catch (error) {
    console.error('Track order error:', error);
    res.status(500).json({
      error: 'Tracking failed',
      message: 'Unable to retrieve tracking information'
    });
  }
});

module.exports = router;
