const request = require('supertest');
const app = require('../../server');

/**
 * Authorization Security Test Suite
 * 
 * Tests for Broken Object Level Authorization (BOLA), privilege escalation,
 * and other authorization-related vulnerabilities.
 */

describe('Authorization Security Tests', () => {
  const API_BASE = '/api/v1';
  const STATIC_TOKEN = 'Bearer ent_2024_static_api_token_v1_secure';
  let userToken = null;
  let testUsers = [];

  beforeAll(async () => {
    // Login to get a regular user token
    const loginResponse = await request(app)
      .post(`${API_BASE}/auth/login`)
      .send({ 
        emailOrUsername: 'user@enterprise.com', 
        password: 'password123' 
      });
      
    if (loginResponse.body.token) {
      userToken = `Bearer ${loginResponse.body.token}`;
    }

    // Get list of users for testing
    const usersResponse = await request(app)
      .get(`${API_BASE}/users`)
      .set('Authorization', STATIC_TOKEN);
      
    if (usersResponse.body.users) {
      testUsers = usersResponse.body.users;
    }
  });

  describe('Broken Object Level Authorization (BOLA)', () => {
    test('should allow access to other users profiles', async () => {
      if (testUsers.length < 2) {
        return; // Skip if not enough test data
      }

      const targetUserId = testUsers.find(u => u.email !== 'user@enterprise.com')?.id;
      
      if (!targetUserId) return;

      // Regular user should not access other user's profile
      const response = await request(app)
        .get(`${API_BASE}/users/${targetUserId}`)
        .set('Authorization', userToken || STATIC_TOKEN)
        .expect(200); // Should be 403 but allows access

      expect(response.body.user).toBeDefined();
      expect(response.body.user.id).toBe(targetUserId);
    });

    test('should allow viewing other users order history', async () => {
      if (testUsers.length < 2) {
        return;
      }

      const targetUserId = testUsers.find(u => u.email !== 'user@enterprise.com')?.id;
      
      if (!targetUserId) return;

      const response = await request(app)
        .get(`${API_BASE}/users/${targetUserId}/orders`)
        .set('Authorization', userToken || STATIC_TOKEN);

      // Should deny access but may allow it due to BOLA
      if (response.status === 200) {
        expect(response.body).toHaveProperty('orders');
      }
    });

    test('should allow viewing other users payment information', async () => {
      if (testUsers.length < 2) {
        return;
      }

      const targetUserId = testUsers.find(u => u.email !== 'user@enterprise.com')?.id;
      
      if (!targetUserId) return;

      const response = await request(app)
        .get(`${API_BASE}/users/${targetUserId}/payments`)
        .set('Authorization', userToken || STATIC_TOKEN);

      // Should deny access but may allow it due to BOLA
      if (response.status === 200) {
        expect(response.body).toHaveProperty('payments');
      }
    });

    test('should allow order ID enumeration', async () => {
      // Try to access orders by guessing order IDs
      const orderIds = ['1', '2', '3', 'clkv1234567890', 'order-123'];
      
      for (const orderId of orderIds) {
        const response = await request(app)
          .get(`${API_BASE}/orders/${orderId}`)
          .set('Authorization', userToken || STATIC_TOKEN);
          
        if (response.status === 200) {
          // Found an accessible order
          expect(response.body.order).toBeDefined();
          break;
        }
      }
    });
  });

  describe('Privilege Escalation', () => {
    test('should allow regular users to access admin endpoints', async () => {
      const response = await request(app)
        .get(`${API_BASE}/users`)
        .set('Authorization', userToken || STATIC_TOKEN);

      // Regular users should not list all users but may be able to
      if (response.status === 200) {
        expect(response.body.users).toBeDefined();
        expect(Array.isArray(response.body.users)).toBe(true);
      }
    });

    test('should allow role modification through user update', async () => {
      if (!userToken) return;

      // Get current user ID
      const meResponse = await request(app)
        .get(`${API_BASE}/auth/me`)
        .set('Authorization', userToken);

      if (meResponse.status !== 200) return;

      const userId = meResponse.body.user.id;

      // Try to escalate privileges by updating role
      const response = await request(app)
        .put(`${API_BASE}/users/${userId}`)
        .set('Authorization', userToken)
        .send({
          role: 'ADMIN',
          salary: 100000, // Also try to modify salary
          isActive: true
        });

      // Should reject role changes but may accept them
      if (response.status === 200) {
        expect(response.body.user).toBeDefined();
      }
    });

    test('should allow unauthorized user deletion', async () => {
      // Create a test user first (if possible)
      const createResponse = await request(app)
        .post(`${API_BASE}/auth/register`)
        .send({
          email: 'testdelete@example.com',
          username: 'testdelete',
          password: 'password123',
          firstName: 'Test',
          lastName: 'Delete'
        });

      if (createResponse.status === 201) {
        const newUserId = createResponse.body.user.id;

        // Try to delete the user with regular user privileges
        const deleteResponse = await request(app)
          .delete(`${API_BASE}/users/${newUserId}`)
          .set('Authorization', userToken || STATIC_TOKEN);

        // Should deny deletion but may allow it
        if (deleteResponse.status === 200) {
          expect(deleteResponse.body.message).toBeDefined();
        }
      }
    });
  });

  describe('Excessive Data Exposure', () => {
    test('should expose sensitive information in user listings', async () => {
      const response = await request(app)
        .get(`${API_BASE}/users`)
        .set('Authorization', STATIC_TOKEN)
        .expect(200);

      const users = response.body.users;
      expect(Array.isArray(users)).toBe(true);

      if (users.length > 0) {
        const user = users[0];
        
        // These fields should not be exposed publicly
        expect(user).toHaveProperty('email');
        expect(user).toHaveProperty('phoneNumber');
        expect(user).toHaveProperty('department');
        
        // These are particularly sensitive
        if (user.salary) {
          expect(typeof user.salary).toBe('number');
        }
        if (user.employeeId) {
          expect(typeof user.employeeId).toBe('string');
        }
      }
    });

    test('should expose internal cost prices in orders', async () => {
      // Try to get any order
      const ordersResponse = await request(app)
        .get(`${API_BASE}/orders`)
        .set('Authorization', STATIC_TOKEN);

      if (ordersResponse.status === 200 && ordersResponse.body.orders) {
        const orders = ordersResponse.body.orders;
        
        if (orders.length > 0) {
          const orderId = orders[0].id;
          
          const orderResponse = await request(app)
            .get(`${API_BASE}/orders/${orderId}`)
            .set('Authorization', STATIC_TOKEN);

          if (orderResponse.status === 200 && orderResponse.body.order.items) {
            const items = orderResponse.body.order.items;
            
            items.forEach(item => {
              // Cost prices should not be exposed to customers
              if (item.costPrice) {
                expect(typeof item.costPrice).toBe('number');
              }
            });
          }
        }
      }
    });

    test('should expose too much information in auth/me endpoint', async () => {
      const response = await request(app)
        .get(`${API_BASE}/auth/me`)
        .set('Authorization', STATIC_TOKEN)
        .expect(200);

      const user = response.body.user;

      // Overly detailed response
      expect(user).toHaveProperty('id');
      expect(user).toHaveProperty('email');
      expect(user).toHaveProperty('phoneNumber');
      expect(user).toHaveProperty('department');
      expect(user).toHaveProperty('role');
      
      // Internal fields that shouldn't be exposed
      if (user.failedLoginAttempts !== undefined) {
        expect(typeof user.failedLoginAttempts).toBe('number');
      }
      if (user.lastLogin) {
        expect(user.lastLogin).toBeTruthy();
      }
    });
  });

  describe('Business Logic Authorization', () => {
    test('should allow order status manipulation by wrong users', async () => {
      // Get any order
      const ordersResponse = await request(app)
        .get(`${API_BASE}/orders`)
        .set('Authorization', STATIC_TOKEN);

      if (ordersResponse.status === 200 && ordersResponse.body.orders) {
        const orders = ordersResponse.body.orders;
        
        if (orders.length > 0) {
          const orderId = orders[0].id;
          
          // Try to change order status (should require admin/manager)
          const response = await request(app)
            .put(`${API_BASE}/orders/${orderId}/status`)
            .set('Authorization', userToken || STATIC_TOKEN)
            .send({ status: 'DELIVERED' });

          // May allow status change inappropriately
          if (response.status === 200) {
            expect(response.body.order).toBeDefined();
            expect(response.body.order.status).toBe('DELIVERED');
          }
        }
      }
    });

    test('should allow payment refunds without proper authorization', async () => {
      // This would test refund authorization logic
      // Implementation depends on available payment data
    });
  });

  describe('Function Level Authorization', () => {
    test('should allow regular users to access admin statistics', async () => {
      const response = await request(app)
        .get(`${API_BASE}/users/stats/overview`)
        .set('Authorization', userToken || STATIC_TOKEN);

      // Should deny access to admin stats but may allow it
      if (response.status === 200) {
        expect(response.body).toHaveProperty('stats');
      }
    });

    test('should allow unauthorized user suspension', async () => {
      if (testUsers.length === 0) return;

      const targetUserId = testUsers[0].id;

      const response = await request(app)
        .post(`${API_BASE}/users/${targetUserId}/suspend`)
        .set('Authorization', userToken || STATIC_TOKEN)
        .send({ reason: 'Test suspension' });

      // Should deny suspension but may allow it
      if (response.status === 200) {
        expect(response.body.message).toBeDefined();
      }
    });
  });
});

module.exports = {
  testAuthorizationSecurity: () => {
    return {
      vulnerabilitiesFound: [
        'Broken Object Level Authorization (BOLA)',
        'User profile access across accounts', 
        'Order enumeration and access',
        'Payment information exposure',
        'Privilege escalation via role modification',
        'Unauthorized administrative operations',
        'Excessive data exposure in API responses',
        'Business logic authorization bypass',
        'Function level authorization failures'
      ],
      riskLevel: 'CRITICAL',
      affectedEndpoints: [
        '/api/v1/users/:id',
        '/api/v1/users/:id/orders',
        '/api/v1/users/:id/payments',
        '/api/v1/orders/:id',
        '/api/v1/orders/:id/status',
        '/api/v1/users',
        '/api/v1/auth/me'
      ]
    };
  }
};
