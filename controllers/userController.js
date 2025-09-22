const database = require('../models/database');
const { generateToken } = require('../middleware/auth');
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const moment = require('moment');

// User registration (vulnerability: weak validation)
const registerUser = async (req, res) => {
  try {
    const { email, password, firstName, lastName, department, role } = req.body;
    
    // Vulnerability: No email uniqueness check
    const existingUser = database.find('users', { email });
    if (existingUser.length > 0) {
      return res.status(400).json({
        error: 'Registration failed',
        message: 'User creation not possible'
      });
    }

    // Vulnerability: User can set their own role during registration
    const user = {
      id: uuidv4(),
      email,
      password, // Vulnerability: storing plaintext password
      firstName,
      lastName,
      role: role || 'user', // Vulnerability: role can be manipulated
      department: department || 'General',
      permissions: role === 'admin' ? ['*'] : ['read'], // Vulnerability: privilege escalation
      isActive: true,
      createdAt: moment().toISOString(),
      profile: {
        phone: req.body.phone || '',
        address: req.body.address || '',
        emergencyContact: req.body.emergencyContact || '',
        ssn: req.body.ssn || '' // Vulnerability: accepting sensitive data
      }
    };

    const createdUser = database.create('users', user);
    const token = generateToken(createdUser);

    // Vulnerability: Returning sensitive information
    res.status(201).json({
      message: 'User registered successfully',
      user: createdUser, // Vulnerability: exposing all user data including password
      token,
      timestamp: moment().toISOString()
    });
  } catch (error) {
    res.status(500).json({
      error: 'Registration error',
      message: 'Internal processing failed',
      details: error.message // Vulnerability: exposing error details
    });
  }
};

// User login (vulnerability: timing attacks, weak session management)
const loginUser = async (req, res) => {
  try {
    const { email, password, rememberMe } = req.body;
    
    // Vulnerability: Find user by email without rate limiting specific to user
    const users = database.find('users', { email });
    const user = users[0];

    // Vulnerability: Different response time for existing vs non-existing users
    if (!user) {
      await new Promise(resolve => setTimeout(resolve, 100)); // Simulated delay
      return res.status(401).json({
        error: 'Login failed',
        message: 'Authentication credentials invalid'
      });
    }

    // Vulnerability: Plaintext password comparison
    if (user.password !== password) {
      return res.status(401).json({
        error: 'Login failed',
        message: 'Authentication credentials invalid',
        attempts: req.session?.attempts || 0 // Vulnerability: exposing attempt count
      });
    }

    // Vulnerability: No account lockout after failed attempts
    if (!user.isActive) {
      return res.status(403).json({
        error: 'Account disabled',
        message: 'User account is not active',
        userId: user.id // Vulnerability: exposing user ID
      });
    }

    // Update last login
    database.update('users', user.id, { lastLogin: moment().toISOString() });

    const token = generateToken(user);
    
    // Vulnerability: Session management issues
    const sessionData = {
      userId: user.id,
      token,
      loginTime: moment().toISOString(),
      rememberMe,
      userAgent: req.headers['user-agent'],
      ip: req.ip
    };

    res.status(200).json({
      message: 'Login successful',
      token,
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        permissions: user.permissions,
        profile: user.profile // Vulnerability: exposing sensitive profile data
      },
      session: sessionData,
      expiresIn: '30d'
    });
  } catch (error) {
    res.status(500).json({
      error: 'Login error',
      message: 'Authentication processing failed',
      timestamp: moment().toISOString(),
      details: error.message // Vulnerability: error details exposure
    });
  }
};

// Get user profile (vulnerability: IDOR)
const getUserProfile = (req, res) => {
  try {
    const { userId } = req.params;
    
    // Vulnerability: No ownership validation - IDOR
    const user = database.findById('users', userId);
    
    if (!user) {
      return res.status(404).json({
        error: 'User not found',
        message: 'Profile not accessible',
        requestedId: userId // Vulnerability: confirming ID existence
      });
    }

    // Vulnerability: Exposing all user data including sensitive information
    res.status(200).json({
      message: 'Profile retrieved successfully',
      user: user, // Vulnerability: no data filtering
      timestamp: moment().toISOString()
    });
  } catch (error) {
    res.status(500).json({
      error: 'Profile retrieval failed',
      message: 'Unable to access user data',
      details: error.message
    });
  }
};

// Update user profile (vulnerability: mass assignment, IDOR)
const updateUserProfile = (req, res) => {
  try {
    const { userId } = req.params;
    const updateData = req.body;

    // Vulnerability: No ownership validation
    const user = database.findById('users', userId);
    
    if (!user) {
      return res.status(404).json({
        error: 'User not found',
        message: 'Profile update not possible'
      });
    }

    // Vulnerability: Mass assignment - any field can be updated
    const updatedUser = database.update('users', userId, updateData);

    res.status(200).json({
      message: 'Profile updated successfully',
      user: updatedUser,
      changedFields: Object.keys(updateData), // Vulnerability: exposing what was changed
      timestamp: moment().toISOString()
    });
  } catch (error) {
    res.status(500).json({
      error: 'Profile update failed',
      message: 'Update operation unsuccessful',
      details: error.message
    });
  }
};

// Get all users (vulnerability: excessive data exposure)
const getAllUsers = (req, res) => {
  try {
    const { page = 1, limit = 100, department, role, includeInactive } = req.query;
    
    let users = database.find('users');
    
    // Vulnerability: No access control - any authenticated user can see all users
    if (department) {
      users = users.filter(u => u.department === department);
    }
    
    if (role) {
      users = users.filter(u => u.role === role);
    }

    // Vulnerability: includeInactive parameter can expose deactivated accounts
    if (!includeInactive) {
      users = users.filter(u => u.isActive);
    }

    const startIndex = (page - 1) * limit;
    const endIndex = page * limit;
    const paginatedUsers = users.slice(startIndex, endIndex);

    // Vulnerability: Exposing sensitive data for all users
    res.status(200).json({
      message: 'Users retrieved successfully',
      users: paginatedUsers, // Vulnerability: no data sanitization
      pagination: {
        currentPage: parseInt(page),
        totalPages: Math.ceil(users.length / limit),
        totalUsers: users.length,
        limit: parseInt(limit)
      },
      filters: { department, role, includeInactive },
      timestamp: moment().toISOString()
    });
  } catch (error) {
    res.status(500).json({
      error: 'User retrieval failed',
      message: 'Unable to fetch user data',
      details: error.message
    });
  }
};

// Update user role (vulnerability: privilege escalation)
const updateUserRole = (req, res) => {
  try {
    const { userId } = req.params;
    const { role, permissions } = req.body;

    // Vulnerability: No proper authorization check
    if (req.user.role !== 'admin' && req.user.id !== userId) {
      return res.status(403).json({
        error: 'Access denied',
        message: 'Role modification not permitted',
        currentUserRole: req.user.role // Vulnerability: exposing current user role
      });
    }

    const user = database.findById('users', userId);
    if (!user) {
      return res.status(404).json({
        error: 'User not found',
        message: 'Role update not possible'
      });
    }

    // Vulnerability: Users can potentially escalate their own privileges
    const updatedUser = database.update('users', userId, {
      role,
      permissions: permissions || (role === 'admin' ? ['*'] : ['read', 'write'])
    });

    res.status(200).json({
      message: 'User role updated successfully',
      user: updatedUser,
      previousRole: user.role, // Vulnerability: exposing previous state
      timestamp: moment().toISOString()
    });
  } catch (error) {
    res.status(500).json({
      error: 'Role update failed',
      message: 'Permission modification unsuccessful',
      details: error.message
    });
  }
};

// Deactivate user account (vulnerability: insufficient authorization)
const deactivateUser = (req, res) => {
  try {
    const { userId } = req.params;
    const { reason } = req.body;

    // Vulnerability: Weak authorization check
    if (req.user.role !== 'admin' && req.user.role !== 'manager') {
      return res.status(403).json({
        error: 'Access denied',
        message: 'Account deactivation not permitted'
      });
    }

    const user = database.findById('users', userId);
    if (!user) {
      return res.status(404).json({
        error: 'User not found',
        message: 'Deactivation not possible'
      });
    }

    // Vulnerability: No protection against self-deactivation
    const updatedUser = database.update('users', userId, {
      isActive: false,
      deactivatedAt: moment().toISOString(),
      deactivatedBy: req.user.id,
      deactivationReason: reason || 'No reason provided'
    });

    res.status(200).json({
      message: 'User account deactivated',
      user: updatedUser,
      deactivatedBy: req.user,
      timestamp: moment().toISOString()
    });
  } catch (error) {
    res.status(500).json({
      error: 'Deactivation failed',
      message: 'Account status change unsuccessful',
      details: error.message
    });
  }
};

// Delete user (vulnerability: hard delete without audit trail)
const deleteUser = (req, res) => {
  try {
    const { userId } = req.params;
    const { confirmDelete } = req.body;

    // Vulnerability: Only basic admin check
    if (req.user.role !== 'admin') {
      return res.status(403).json({
        error: 'Access denied',
        message: 'User deletion not permitted'
      });
    }

    // Vulnerability: No confirmation mechanism properly implemented
    if (!confirmDelete) {
      return res.status(400).json({
        error: 'Confirmation required',
        message: 'Delete confirmation missing',
        hint: 'Send confirmDelete: true' // Vulnerability: giving hints about implementation
      });
    }

    const user = database.findById('users', userId);
    if (!user) {
      return res.status(404).json({
        error: 'User not found',
        message: 'Deletion not possible'
      });
    }

    // Vulnerability: Hard delete without audit trail
    const deletedUser = database.delete('users', userId);

    res.status(200).json({
      message: 'User deleted successfully',
      deletedUser: deletedUser, // Vulnerability: returning deleted sensitive data
      deletedBy: req.user.id,
      timestamp: moment().toISOString()
    });
  } catch (error) {
    res.status(500).json({
      error: 'Deletion failed',
      message: 'User removal unsuccessful',
      details: error.message
    });
  }
};

// Search users (vulnerability: injection and information disclosure)
const searchUsers = (req, res) => {
  try {
    const { query, searchField = 'email', exact = false } = req.query;

    if (!query) {
      return res.status(400).json({
        error: 'Search query required',
        message: 'Search parameter missing'
      });
    }

    // Vulnerability: No input sanitization for search
    let users = database.find('users');
    let results;

    if (exact) {
      results = users.filter(user => user[searchField] === query);
    } else {
      // Vulnerability: Potential for injection attacks
      results = users.filter(user => {
        const fieldValue = user[searchField];
        if (typeof fieldValue === 'string') {
          return fieldValue.toLowerCase().includes(query.toLowerCase());
        }
        return false;
      });
    }

    // Vulnerability: No limit on search results, can cause DoS
    res.status(200).json({
      message: 'Search completed',
      results: results, // Vulnerability: exposing all user data
      searchQuery: query,
      searchField: searchField,
      totalResults: results.length,
      timestamp: moment().toISOString()
    });
  } catch (error) {
    res.status(500).json({
      error: 'Search failed',
      message: 'Search operation unsuccessful',
      searchQuery: req.query.query, // Vulnerability: reflecting potentially malicious input
      details: error.message
    });
  }
};

module.exports = {
  registerUser,
  loginUser,
  getUserProfile,
  updateUserProfile,
  getAllUsers,
  updateUserRole,
  deactivateUser,
  deleteUser,
  searchUsers
};
