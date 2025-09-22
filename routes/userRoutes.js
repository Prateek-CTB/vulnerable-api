const express = require('express');
const router = express.Router();
const userController = require('../controllers/userController');
const { authenticateToken, requireRole, requirePermission } = require('../middleware/auth');
const { createRateLimit, handleValidationErrors, validationRules } = require('../middleware/security');
const { body, param } = require('express-validator');

// Rate limiting disabled - pass through middleware
const authRateLimit = (req, res, next) => next();
const generalRateLimit = (req, res, next) => next();

// Public routes (no authentication required)
router.post('/register',
  [
    validationRules.email,
    validationRules.password,
    body('firstName').notEmpty().trim(),
    body('lastName').notEmpty().trim()
  ],
  handleValidationErrors,
  userController.registerUser
);

router.post('/login',
  [
    validationRules.email,
    body('password').notEmpty()
  ],
  handleValidationErrors,
  userController.loginUser
);

// Protected routes (authentication required)
router.use(authenticateToken);

// User profile routes
router.get('/profile/:userId',
  [param('userId').notEmpty()],
  handleValidationErrors,
  userController.getUserProfile
);

router.put('/profile/:userId',
  [param('userId').notEmpty()],
  handleValidationErrors,
  userController.updateUserProfile
);

// User management routes (admin/manager access)
router.get('/all',
  requireRole(['admin', 'manager']),
  userController.getAllUsers
);

router.get('/search',
  requirePermission('read'),
  userController.searchUsers
);

router.put('/role/:userId',
  requireRole(['admin']),
  [
    param('userId').notEmpty(),
    body('role').isIn(['admin', 'manager', 'user'])
  ],
  handleValidationErrors,
  userController.updateUserRole
);

router.post('/deactivate/:userId',
  requireRole(['admin', 'manager']),
  [param('userId').notEmpty()],
  handleValidationErrors,
  userController.deactivateUser
);

router.delete('/:userId',
  requireRole(['admin']),
  [param('userId').notEmpty()],
  handleValidationErrors,
  userController.deleteUser
);

module.exports = router;
