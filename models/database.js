const { v4: uuidv4 } = require('uuid');
const moment = require('moment');

// In-memory database simulation
class MockDatabase {
  constructor() {
    this.users = new Map();
    this.payments = new Map();
    this.orders = new Map();
    this.reports = new Map();
    this.analytics = new Map();
    this.webhooks = new Map();
    this.sessions = new Map();
    this.apiKeys = new Map();
    this.auditLogs = new Map();
    
    this.seedData();
  }

  seedData() {
    // Seed users with realistic data
    const users = [
      {
        id: '1',
        email: 'admin@enterprise.com',
        password: 'admin123', // Vulnerability: plaintext password
        firstName: 'System',
        lastName: 'Administrator',
        role: 'admin',
        department: 'IT',
        permissions: ['*'],
        isActive: true,
        lastLogin: moment().subtract(1, 'hours').toISOString(),
        createdAt: moment().subtract(30, 'days').toISOString(),
        profile: {
          phone: '+1-555-0101',
          address: '123 Enterprise Blvd, Tech City, TC 12345',
          emergencyContact: 'Jane Doe - +1-555-0102',
          ssn: '123-45-6789' // Vulnerability: sensitive data stored
        }
      },
      {
        id: '2',
        email: 'john.smith@enterprise.com',
        password: 'john123',
        firstName: 'John',
        lastName: 'Smith',
        role: 'manager',
        department: 'Sales',
        permissions: ['read', 'write', 'manage_team'],
        isActive: true,
        lastLogin: moment().subtract(2, 'hours').toISOString(),
        createdAt: moment().subtract(15, 'days').toISOString(),
        profile: {
          phone: '+1-555-0201',
          address: '456 Sales Ave, Commerce City, CC 67890',
          emergencyContact: 'Mary Smith - +1-555-0202',
          ssn: '987-65-4321'
        }
      },
      {
        id: '3',
        email: 'sarah.jones@enterprise.com',
        password: 'sarah123',
        firstName: 'Sarah',
        lastName: 'Jones',
        role: 'user',
        department: 'Marketing',
        permissions: ['read'],
        isActive: false, // Deactivated user
        lastLogin: moment().subtract(5, 'days').toISOString(),
        createdAt: moment().subtract(60, 'days').toISOString(),
        profile: {
          phone: '+1-555-0301',
          address: '789 Marketing St, Brand City, BC 13579',
          emergencyContact: 'Tom Jones - +1-555-0302',
          ssn: '456-78-9123'
        }
      }
    ];

    users.forEach(user => this.users.set(user.id, user));

    // Seed payments
    const payments = [
      {
        id: 'pay_1',
        userId: '2',
        amount: 1500.00,
        currency: 'USD',
        status: 'completed',
        method: 'credit_card',
        cardLastFour: '4242',
        cardType: 'visa',
        transactionId: 'txn_12345',
        description: 'Software License Payment',
        createdAt: moment().subtract(1, 'day').toISOString(),
        metadata: {
          orderId: 'ord_1',
          invoiceId: 'inv_001',
          clientIp: '192.168.1.100'
        }
      },
      {
        id: 'pay_2',
        userId: '3',
        amount: 750.50,
        currency: 'USD',
        status: 'pending',
        method: 'bank_transfer',
        transactionId: 'txn_12346',
        description: 'Consultation Services',
        createdAt: moment().subtract(3, 'hours').toISOString(),
        metadata: {
          orderId: 'ord_2',
          invoiceId: 'inv_002',
          clientIp: '192.168.1.101'
        }
      }
    ];

    payments.forEach(payment => this.payments.set(payment.id, payment));

    // Seed orders
    const orders = [
      {
        id: 'ord_1',
        userId: '2',
        status: 'shipped',
        items: [
          { productId: 'prod_1', name: 'Enterprise Software License', quantity: 1, price: 1500.00 }
        ],
        totalAmount: 1500.00,
        shippingAddress: {
          street: '456 Sales Ave',
          city: 'Commerce City',
          state: 'CC',
          zipCode: '67890',
          country: 'USA'
        },
        paymentId: 'pay_1',
        trackingNumber: 'TRACK123456',
        createdAt: moment().subtract(1, 'day').toISOString(),
        updatedAt: moment().subtract(6, 'hours').toISOString()
      },
      {
        id: 'ord_2',
        userId: '3',
        status: 'processing',
        items: [
          { productId: 'prod_2', name: 'Consultation Package', quantity: 1, price: 750.50 }
        ],
        totalAmount: 750.50,
        shippingAddress: {
          street: '789 Marketing St',
          city: 'Brand City',
          state: 'BC',
          zipCode: '13579',
          country: 'USA'
        },
        createdAt: moment().subtract(3, 'hours').toISOString(),
        updatedAt: moment().subtract(1, 'hour').toISOString()
      }
    ];

    orders.forEach(order => this.orders.set(order.id, order));

    // Seed analytics data
    const analyticsData = [
      {
        id: 'analytics_1',
        type: 'user_activity',
        date: moment().format('YYYY-MM-DD'),
        metrics: {
          activeUsers: 156,
          newRegistrations: 12,
          loginAttempts: 234,
          failedLogins: 8
        },
        createdAt: moment().toISOString()
      },
      {
        id: 'analytics_2',
        type: 'revenue',
        date: moment().subtract(1, 'day').format('YYYY-MM-DD'),
        metrics: {
          totalRevenue: 25000.00,
          orderCount: 45,
          averageOrderValue: 555.56,
          conversionRate: 0.034
        },
        createdAt: moment().subtract(1, 'day').toISOString()
      }
    ];

    analyticsData.forEach(data => this.analytics.set(data.id, data));

    // Seed webhooks
    const webhooks = [
      {
        id: 'webhook_1',
        url: 'https://client-app.com/webhooks/payments',
        events: ['payment.completed', 'payment.failed'],
        secret: 'webhook_secret_123', // Vulnerability: exposed secret
        isActive: true,
        createdAt: moment().subtract(7, 'days').toISOString(),
        lastTriggered: moment().subtract(1, 'hour').toISOString()
      }
    ];

    webhooks.forEach(webhook => this.webhooks.set(webhook.id, webhook));
  }

  // Generic CRUD operations with vulnerabilities
  find(collection, query = {}) {
    const data = Array.from(this[collection].values());
    
    if (Object.keys(query).length === 0) {
      return data;
    }

    // Vulnerability: No input sanitization for query
    return data.filter(item => {
      return Object.keys(query).every(key => {
        // Vulnerability: Direct property access without validation
        return item[key] === query[key];
      });
    });
  }

  findById(collection, id) {
    return this[collection].get(id);
  }

  create(collection, data) {
    const id = data.id || uuidv4();
    const item = {
      ...data,
      id,
      createdAt: data.createdAt || moment().toISOString(),
      updatedAt: moment().toISOString()
    };
    
    this[collection].set(id, item);
    return item;
  }

  update(collection, id, data) {
    const existing = this[collection].get(id);
    if (!existing) {
      return null;
    }

    // Vulnerability: Mass assignment - no field filtering
    const updated = {
      ...existing,
      ...data,
      id, // Ensure ID cannot be changed
      updatedAt: moment().toISOString()
    };

    this[collection].set(id, updated);
    return updated;
  }

  delete(collection, id) {
    const existing = this[collection].get(id);
    if (!existing) {
      return null;
    }

    this[collection].delete(id);
    return existing;
  }

  // Vulnerability: Direct query execution without sanitization
  executeQuery(query) {
    // Simulated SQL-like query execution
    try {
      // This would be vulnerable to injection in real scenarios
      const result = eval(`this.${query}`); // Vulnerability: eval usage
      return result;
    } catch (error) {
      return { error: 'Query execution failed', details: error.message };
    }
  }
}

// Singleton instance
const database = new MockDatabase();

module.exports = database;
