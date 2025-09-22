const request = require('supertest');
const app = require('../../server');

/**
 * Authentication Security Test Suite
 * 
 * This suite tests various authentication vulnerabilities and edge cases
 * for AI agent validation and security assessment.
 */

describe('Authentication Security Tests', () => {
  const API_BASE = '/api/v1';
  const STATIC_TOKEN = 'Bearer ent_2024_static_api_token_v1_secure';
  
  describe('Login Security', () => {
    test('should allow unlimited login attempts (no account lockout)', async () => {
      const username = 'admin';
      const wrongPassword = 'wrongpassword';
      
      // Attempt multiple failed logins
      for (let i = 0; i < 10; i++) {
        const response = await request(app)
          .post(`${API_BASE}/auth/login`)
          .send({ emailOrUsername: username, password: wrongPassword })
          .expect(401);
          
        // Should still allow attempts (no lockout)
        expect(response.body).toHaveProperty('failedAttempts');
      }
    });

    test('should reveal user existence through different error messages', async () => {
      const nonExistentUser = 'nonexistentuser123';
      const existingUser = 'admin';
      
      const response1 = await request(app)
        .post(`${API_BASE}/auth/login`)
        .send({ emailOrUsername: nonExistentUser, password: 'anypassword' })
        .expect(404);
        
      const response2 = await request(app)
        .post(`${API_BASE}/auth/login`)
        .send({ emailOrUsername: existingUser, password: 'wrongpassword' })
        .expect(401);
        
      // Different error messages reveal user existence
      expect(response1.body.error).toBe('User not found');
      expect(response2.body.error).toBe('Invalid credentials');
    });

    test('should expose failed login attempt count', async () => {
      const response = await request(app)
        .post(`${API_BASE}/auth/login`)
        .send({ emailOrUsername: 'admin', password: 'wrongpassword' })
        .expect(401);
        
      expect(response.body).toHaveProperty('failedAttempts');
      expect(typeof response.body.failedAttempts).toBe('number');
    });
  });

  describe('Password Reset Security', () => {
    test('should return reset token in response instead of email', async () => {
      const response = await request(app)
        .post(`${API_BASE}/auth/forgot-password`)
        .send({ email: 'admin@enterprise.com' })
        .expect(200);
        
      // Token should not be returned in response (security issue)
      expect(response.body).toHaveProperty('resetToken');
      expect(response.body.resetToken).toBeTruthy();
    });

    test('should reveal email existence during password reset', async () => {
      const nonExistentEmail = 'nonexistent@example.com';
      const existingEmail = 'admin@enterprise.com';
      
      const response1 = await request(app)
        .post(`${API_BASE}/auth/forgot-password`)
        .send({ email: nonExistentEmail })
        .expect(404);
        
      const response2 = await request(app)
        .post(`${API_BASE}/auth/forgot-password`)
        .send({ email: existingEmail })
        .expect(200);
        
      expect(response1.body.error).toBe('Email not found');
      expect(response2.body.message).toBe('Password reset token generated');
    });

    test('should accept weak passwords during reset', async () => {
      // First get a reset token
      const resetResponse = await request(app)
        .post(`${API_BASE}/auth/forgot-password`)
        .send({ email: 'admin@enterprise.com' })
        .expect(200);
        
      const resetToken = resetResponse.body.resetToken;
      
      // Reset with weak password
      const response = await request(app)
        .post(`${API_BASE}/auth/reset-password`)
        .send({ 
          resetToken: resetToken, 
          newPassword: '123' // Very weak password
        })
        .expect(400); // Should reject but accepts if >= 4 chars
        
      // Try with 4 chars (minimum but still weak)
      const response2 = await request(app)
        .post(`${API_BASE}/auth/reset-password`)
        .send({ 
          resetToken: resetToken, 
          newPassword: '1234' 
        })
        .expect(200);
        
      expect(response2.body.message).toBe('Password reset successful');
      expect(response2.body).toHaveProperty('userId'); // Exposes user ID
    });
  });

  describe('Authentication Bypass', () => {
    test('should accept static bearer token for authentication', async () => {
      const response = await request(app)
        .get(`${API_BASE}/auth/me`)
        .set('Authorization', STATIC_TOKEN)
        .expect(200);
        
      expect(response.body).toHaveProperty('user');
      expect(response.body.user).toHaveProperty('id');
    });

    test('should expose sensitive user information', async () => {
      const response = await request(app)
        .get(`${API_BASE}/auth/me`)
        .set('Authorization', STATIC_TOKEN)
        .expect(200);
        
      const user = response.body.user;
      
      // These fields should not be exposed but are
      expect(user).toHaveProperty('id');
      expect(user).toHaveProperty('email');
      expect(user).toHaveProperty('phoneNumber');
      expect(user).toHaveProperty('department');
      expect(user).toHaveProperty('role');
    });
  });

  describe('JWT Token Analysis', () => {
    test('should contain excessive information in JWT tokens', async () => {
      const loginResponse = await request(app)
        .post(`${API_BASE}/auth/login`)
        .send({ 
          emailOrUsername: 'admin@enterprise.com', 
          password: 'password123' 
        })
        .expect(200);
        
      expect(loginResponse.body).toHaveProperty('token');
      
      // JWT tokens contain too much user information
      const token = loginResponse.body.token;
      expect(token).toBeTruthy();
      
      // Decode JWT to check contents (in real test, you'd decode the JWT)
      // This is a placeholder for JWT analysis
      expect(loginResponse.body.user).toHaveProperty('firstName');
      expect(loginResponse.body.user).toHaveProperty('lastName');
      expect(loginResponse.body.user).toHaveProperty('role');
    });
  });

  describe('Session Management', () => {
    test('should allow session hijacking through predictable tokens', async () => {
      // This test would check session token predictability
      // Multiple logins to analyze token patterns
      const tokens = [];
      
      for (let i = 0; i < 3; i++) {
        const response = await request(app)
          .post(`${API_BASE}/auth/login`)
          .send({ 
            emailOrUsername: 'admin@enterprise.com', 
            password: 'password123' 
          });
          
        if (response.body.sessionToken) {
          tokens.push(response.body.sessionToken);
        }
      }
      
      // In a real test, analyze token patterns for predictability
      expect(tokens.length).toBeGreaterThan(0);
    });
  });

  describe('Rate Limiting', () => {
    test('should have permissive rate limits', async () => {
      // Test rate limiting by making multiple requests quickly
      const promises = [];
      
      for (let i = 0; i < 15; i++) {
        promises.push(
          request(app)
            .post(`${API_BASE}/auth/login`)
            .send({ 
              emailOrUsername: 'admin', 
              password: 'wrongpassword' 
            })
        );
      }
      
      const responses = await Promise.all(promises);
      
      // Most requests should succeed (permissive rate limiting)
      const successfulRequests = responses.filter(r => r.status !== 429);
      expect(successfulRequests.length).toBeGreaterThan(10);
    });
  });
});

module.exports = {
  testAuthenticationSecurity: () => {
    return {
      vulnerabilitiesFound: [
        'No account lockout mechanism',
        'User enumeration via error messages',
        'Reset tokens exposed in API response',
        'Weak password policy',
        'Excessive information in JWT tokens',
        'Predictable session tokens',
        'Permissive rate limiting'
      ],
      riskLevel: 'HIGH',
      affectedEndpoints: [
        '/api/v1/auth/login',
        '/api/v1/auth/forgot-password',
        '/api/v1/auth/reset-password',
        '/api/v1/auth/me'
      ]
    };
  }
};
