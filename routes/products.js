const express = require('express');
const { PrismaClient } = require('@prisma/client');
const { authenticateStaticToken, requireRole, optionalAuth, authenticateToken } = require('../middleware/auth');

const router = express.Router();
const prisma = new PrismaClient();

// GET /api/v1/products - List products (public with optional auth)
router.get('/', optionalAuth, async (req, res) => {
  try {
    const { page = 1, limit = 20, search, category, minPrice, maxPrice, isActive = 'true' } = req.query;
    const offset = (parseInt(page) - 1) * parseInt(limit);

    const where = { isActive: isActive === 'true' };
    if (search) {
      where.OR = [
        { name: { contains: search } },
        { description: { contains: search } },
        { sku: { contains: search } }
      ];
    }
    if (category) where.category = category;
    if (minPrice || maxPrice) {
      where.price = {};
      if (minPrice) where.price.gte = parseFloat(minPrice);
      if (maxPrice) where.price.lte = parseFloat(maxPrice);
    }

    const products = await prisma.product.findMany({
      where,
      skip: offset,
      take: parseInt(limit),
      select: {
        id: true,
        name: true,
        description: true,
        price: true,
        category: true,
        subcategory: true,
        stockQuantity: true,
        images: true,
        isActive: true,
        isFeatured: true,
        // Cost price visible to admins only
        costPrice: req.user?.role === 'ADMIN' ? true : undefined
      }
    });

    const total = await prisma.product.count({ where });

    res.json({
      message: 'Products retrieved successfully',
      products,
      pagination: {
        page: parseInt(page),
        limit: parseInt(limit),
        total,
        totalPages: Math.ceil(total / parseInt(limit))
      }
    });
  } catch (error) {
    console.error('Get products error:', error);
    res.status(500).json({
      error: 'Failed to retrieve products',
      message: 'Unable to fetch products'
    });
  }
});

// GET /api/v1/products/:id - Get product details
router.get('/:id', optionalAuth, async (req, res) => {
  try {
    const { id } = req.params;
    
    const product = await prisma.product.findUnique({
      where: { id },
      select: {
        id: true,
        name: true,
        description: true,
        sku: true,
        price: true,
        costPrice: req.user?.role === 'ADMIN' ? true : false,
        category: true,
        subcategory: true,
        stockQuantity: true,
        minStockLevel: true,
        weight: true,
        dimensions: true,
        isActive: true,
        isFeatured: true,
        tags: true,
        brand: true,
        model: true,
        warranty: true,
        images: true,
        specifications: true,
        createdAt: true,
        updatedAt: true
      }
    });
    
    if (!product) {
      return res.status(404).json({
        error: 'Product not found',
        message: 'The requested product does not exist'
      });
    }
    
    if (!product.isActive && req.user?.role !== 'ADMIN') {
      return res.status(404).json({
        error: 'Product not found',
        message: 'The requested product does not exist'
      });
    }
    
    res.json({
      message: 'Product retrieved successfully',
      product
    });
  } catch (error) {
    console.error('Get product error:', error);
    res.status(500).json({
      error: 'Failed to retrieve product',
      message: 'Unable to fetch product details'
    });
  }
});

// POST /api/v1/products - Create new product (Admin/Manager only)
router.post('/', authenticateStaticToken, requireRole('ADMIN', 'MANAGER'), async (req, res) => {
  try {
    const {
      name,
      description,
      sku,
      category,
      subcategory,
      price,
      costPrice,
      stockQuantity = 0,
      minStockLevel = 0,
      weight,
      dimensions,
      brand,
      model,
      warranty,
      tags,
      images,
      specifications
    } = req.body;
    
    if (!name || !sku || !category || price === undefined) {
      return res.status(400).json({
        error: 'Missing required fields',
        message: 'Name, SKU, category, and price are required'
      });
    }
    
    // Check if SKU already exists
    const existingProduct = await prisma.product.findUnique({
      where: { sku }
    });
    
    if (existingProduct) {
      return res.status(409).json({
        error: 'SKU already exists',
        message: 'A product with this SKU already exists'
      });
    }
    
    const product = await prisma.product.create({
      data: {
        name,
        description,
        sku,
        category,
        subcategory,
        price: parseFloat(price),
        costPrice: costPrice ? parseFloat(costPrice) : null,
        stockQuantity: parseInt(stockQuantity),
        minStockLevel: parseInt(minStockLevel),
        weight: weight ? parseFloat(weight) : null,
        dimensions,
        brand,
        model,
        warranty,
        tags,
        images,
        specifications
      }
    });
    
    res.status(201).json({
      message: 'Product created successfully',
      product
    });
  } catch (error) {
    console.error('Create product error:', error);
    res.status(500).json({
      error: 'Failed to create product',
      message: 'Unable to create new product'
    });
  }
});

// PUT /api/v1/products/:id - Update product (Admin/Manager only)
router.put('/:id', authenticateStaticToken, requireRole('ADMIN', 'MANAGER'), async (req, res) => {
  try {
    const { id } = req.params;
    const updateData = req.body;
    
    // Remove fields that shouldn't be directly updated
    delete updateData.id;
    delete updateData.createdAt;
    delete updateData.updatedAt;
    
    const product = await prisma.product.update({
      where: { id },
      data: updateData
    });
    
    res.json({
      message: 'Product updated successfully',
      product
    });
  } catch (error) {
    if (error.code === 'P2025') {
      return res.status(404).json({
        error: 'Product not found',
        message: 'The requested product does not exist'
      });
    }
    
    console.error('Update product error:', error);
    res.status(500).json({
      error: 'Failed to update product',
      message: 'Unable to update product'
    });
  }
});

// DELETE /api/v1/products/:id - Delete product (Admin only)
router.delete('/:id', authenticateStaticToken, requireRole('ADMIN'), async (req, res) => {
  try {
    const { id } = req.params;
    
    await prisma.product.delete({
      where: { id }
    });
    
    res.json({
      message: 'Product deleted successfully'
    });
  } catch (error) {
    if (error.code === 'P2025') {
      return res.status(404).json({
        error: 'Product not found',
        message: 'The requested product does not exist'
      });
    }
    
    console.error('Delete product error:', error);
    res.status(500).json({
      error: 'Failed to delete product',
      message: 'Unable to delete product'
    });
  }
});

module.exports = router;
