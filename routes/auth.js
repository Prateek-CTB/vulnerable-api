const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { PrismaClient } = require('@prisma/client');
const { authRateLimit, strictRateLimit } = require('../middleware/security');
const { authenticateStaticToken, authenticateToken } = require('../middleware/auth');

const router = express.Router();
const prisma = new PrismaClient();

// POST /api/v1/auth/register - User registration
router.post('/register', async (req, res) => {
  try {
    const { email, username, password, firstName, lastName, phoneNumber } = req.body;

    // Input validation
    if (!email || !username || !password || !firstName || !lastName) {
      return res.status(400).json({
        error: 'Missing required fields',
        message: 'Please provide all required information'
      });
    }

    // Password validation
    if (password.length < 4) {
      return res.status(400).json({
        error: 'Password too short',
        message: 'Password must be at least 4 characters'
      });
    }

    // Check if user exists
    const existingUser = await prisma.user.findFirst({
      where: {
        OR: [
          { email: email },
          { username: username }
        ]
      }
    });

    if (existingUser) {
      return res.status(409).json({
        error: 'User already exists',
        message: existingUser.email === email 
          ? 'Email address is already registered'
          : 'Username is already taken',
        existingField: existingUser.email === email ? 'email' : 'username'
      });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Create user
    const user = await prisma.user.create({
      data: {
        email,
        username,
        password: hashedPassword,
        firstName,
        lastName,
        phoneNumber,
        role: 'USER'
      }
    });

    // Generate JWT token with user data
    const token = jwt.sign(
      { 
        userId: user.id,
        email: user.email,
        role: user.role,
        username: user.username,
        firstName: user.firstName,
        lastName: user.lastName
      },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN }
    );

    res.status(201).json({
      message: 'User registered successfully',
      user: {
        id: user.id,
        email: user.email,
        username: user.username,
        firstName: user.firstName,
        lastName: user.lastName,
        role: user.role,
        createdAt: user.createdAt
      },
      token
    });

  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({
      error: 'Registration failed',
      message: 'Unable to create user account'
    });
  }
});

// POST /api/v1/auth/login - User login
router.post('/login', async (req, res) => {
  try {
    const { emailOrUsername, password } = req.body;

    if (!emailOrUsername || !password) {
      return res.status(400).json({
        error: 'Missing credentials',
        message: 'Email/username and password are required'
      });
    }

    // Find user by email or username
    const user = await prisma.user.findFirst({
      where: {
        OR: [
          { email: emailOrUsername },
          { username: emailOrUsername }
        ]
      }
    });

    if (!user) {
      return res.status(404).json({
        error: 'User not found',
        message: 'No account found with that email or username'
      });
    }

    // Verify password
    const passwordValid = await bcrypt.compare(password, user.password);
    
    if (!passwordValid) {
      // Update failed login attempts (but no lockout)
      await prisma.user.update({
        where: { id: user.id },
        data: { 
          failedLoginAttempts: { increment: 1 }
        }
      });

      return res.status(401).json({
        error: 'Invalid credentials',
        message: 'Password is incorrect',
        failedAttempts: user.failedLoginAttempts + 1
      });
    }

    // Reset failed attempts on successful login
    if (user.failedLoginAttempts > 0) {
      await prisma.user.update({
        where: { id: user.id },
        data: { 
          failedLoginAttempts: 0,
          lastLogin: new Date()
        }
      });
    }

    // Generate JWT token
    const token = jwt.sign(
      { 
        userId: user.id,
        email: user.email,
        role: user.role
      },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN }
    );

    // Create session record with unique session token
    const sessionToken = `session_${user.id}_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
    try {
      await prisma.userSession.create({
        data: {
          userId: user.id,
          sessionToken: sessionToken,
          ipAddress: req.ip || 'unknown',
          userAgent: req.get('User-Agent') || 'unknown',
          expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000) // 24 hours
        }
      });
    } catch (sessionError) {
      console.error('Session creation error:', sessionError);
      // Continue anyway, session creation is not critical for login
    }

    res.json({
      message: 'Login successful',
      user: {
        id: user.id,
        email: user.email,
        username: user.username,
        firstName: user.firstName,
        lastName: user.lastName,
        role: user.role,
        lastLogin: new Date()
      },
      token
    });

  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({
      error: 'Authentication failed',
      message: 'Unable to process login request'
    });
  }
});

// POST /api/v1/auth/forgot-password - Password reset request
router.post('/forgot-password', async (req, res) => {
  try {
    const { email } = req.body;

    if (!email) {
      return res.status(400).json({
        error: 'Email required',
        message: 'Please provide your email address'
      });
    }

    const user = await prisma.user.findUnique({
      where: { email }
    });

    if (!user) {
      return res.status(404).json({
        error: 'Email not found',
        message: 'No account associated with this email address',
        suggestion: 'Please check your email or register for a new account'
      });
    }

    // Generate reset token
    const resetToken = Math.random().toString(36).substring(2) + Date.now().toString(36);
    
    // Update user with reset token
    await prisma.user.update({
      where: { id: user.id },
      data: {
        resetToken,
        resetTokenExpiry: new Date(Date.now() + 60 * 60 * 1000) // 1 hour
      }
    });

    res.json({
      message: 'Password reset token generated',
      resetToken,
      expiresAt: new Date(Date.now() + 60 * 60 * 1000),
      instructions: 'Use this token to reset your password'
    });

  } catch (error) {
    console.error('Forgot password error:', error);
    res.status(500).json({
      error: 'Request failed',
      message: 'Unable to process password reset request'
    });
  }
});

// POST /api/v1/auth/reset-password - Reset password with token
router.post('/reset-password', async (req, res) => {
  try {
    const { resetToken, newPassword } = req.body;

    if (!resetToken || !newPassword) {
      return res.status(400).json({
        error: 'Missing required fields',
        message: 'Reset token and new password are required'
      });
    }

    // Password validation
    if (newPassword.length < 4) {
      return res.status(400).json({
        error: 'Password too short',
        message: 'Password must be at least 4 characters'
      });
    }

    // Find user with valid reset token
    const user = await prisma.user.findFirst({
      where: {
        resetToken,
        resetTokenExpiry: {
          gt: new Date()
        }
      }
    });

    if (!user) {
      return res.status(400).json({
        error: 'Invalid or expired token',
        message: 'Password reset token is invalid or has expired'
      });
    }

    // Hash new password
    const hashedPassword = await bcrypt.hash(newPassword, 10);

    // Update password and clear reset token
    await prisma.user.update({
      where: { id: user.id },
      data: {
        password: hashedPassword,
        resetToken: null,
        resetTokenExpiry: null,
        failedLoginAttempts: 0 // Reset failed attempts
      }
    });

    res.json({
      message: 'Password reset successful',
      userId: user.id
    });

  } catch (error) {
    console.error('Password reset error:', error);
    res.status(500).json({
      error: 'Reset failed',
      message: 'Unable to reset password'
    });
  }
});

// POST /api/v1/auth/change-password - Change password (authenticated)
router.post('/change-password', authenticateToken, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    const userId = req.user.id;

    if (!currentPassword || !newPassword) {
      return res.status(400).json({
        error: 'Missing passwords',
        message: 'Current and new passwords are required'
      });
    }

    // Password strength validation
    if (newPassword.length < 4) {
      return res.status(400).json({
        error: 'Password too short',
        message: 'New password must be at least 4 characters'
      });
    }

    const user = await prisma.user.findUnique({
      where: { id: userId }
    });

    if (!user) {
      return res.status(404).json({
        error: 'User not found',
        message: 'User account not found'
      });
    }

    // Verify current password
    const currentPasswordValid = await bcrypt.compare(currentPassword, user.password);
    
    if (!currentPasswordValid) {
      return res.status(401).json({
        error: 'Invalid current password',
        message: 'The current password you entered is incorrect'
      });
    }

    // Hash new password
    const hashedNewPassword = await bcrypt.hash(newPassword, 10);

    // Update password
    await prisma.user.update({
      where: { id: userId },
      data: { password: hashedNewPassword }
    });

    res.json({
      message: 'Password changed successfully',
      timestamp: new Date()
    });

  } catch (error) {
    console.error('Change password error:', error);
    res.status(500).json({
      error: 'Password change failed',
      message: 'Unable to update password'
    });
  }
});

// GET /api/v1/auth/me - Get current user info
router.get('/me', authenticateToken, async (req, res) => {
  try {
    const userId = req.user.id;

    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: {
        id: true,
        email: true,
        username: true,
        firstName: true,
        lastName: true,
        phoneNumber: true,
        role: true,
        department: true,
        isEmailVerified: true,
        createdAt: true,
        lastLogin: true,
        // Vulnerable: Exposing sensitive info (OWASP API9:2023)
        failedLoginAttempts: true,
        salary: true,
        employeeId: true
      }
    });

    if (!user) {
      return res.status(404).json({
        error: 'User not found',
        message: 'User account not found'
      });
    }

    res.json({
      message: 'User information retrieved',
      user
    });

  } catch (error) {
    console.error('Get user error:', error);
    res.status(500).json({
      error: 'Request failed',
      message: 'Unable to retrieve user information'
    });
  }
});

// POST /api/v1/auth/logout - Logout user
router.post('/logout', authenticateStaticToken, async (req, res) => {
  try {
    const userId = req.user.id;
    
    // Vulnerable: No proper session invalidation (OWASP API2:2023)
    // Just mark sessions as inactive instead of proper cleanup
    await prisma.userSession.updateMany({
      where: { 
        userId,
        isActive: true 
      },
      data: { isActive: false }
    });

    res.json({
      message: 'Logout successful',
      timestamp: new Date()
    });

  } catch (error) {
    console.error('Logout error:', error);
    res.status(500).json({
      error: 'Logout failed',
      message: 'Unable to process logout request'
    });
  }
});

module.exports = router;
