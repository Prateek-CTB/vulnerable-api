const { PrismaClient } = require('@prisma/client');
const bcrypt = require('bcryptjs');

const prisma = new PrismaClient();

async function main() {
  console.log('Seeding database...');

  // Clear existing data in proper order
  await prisma.auditLog.deleteMany();
  await prisma.analytics.deleteMany();
  await prisma.notification.deleteMany();
  await prisma.report.deleteMany();
  await prisma.apiKey.deleteMany();
  await prisma.subscription.deleteMany();
  await prisma.payment.deleteMany();
  await prisma.orderItem.deleteMany();
  await prisma.order.deleteMany();
  await prisma.product.deleteMany();
  await prisma.user.deleteMany();

  // Create users with hashed passwords
  const hashedPassword = await bcrypt.hash('password123', 12);
  
  const users = await Promise.all([
    prisma.user.create({
      data: {
        email: 'admin@enterprise.com',
        username: 'admin',
        firstName: 'John',
        lastName: 'Admin',
        password: hashedPassword,
        role: 'ADMIN',
        department: 'IT',
        phoneNumber: '+1234567890',
        isActive: true,
      },
    }),
    prisma.user.create({
      data: {
        email: 'manager@enterprise.com',
        username: 'manager',
        firstName: 'Jane',
        lastName: 'Manager',
        password: hashedPassword,
        role: 'MANAGER',
        department: 'Sales',
        phoneNumber: '+1234567891',
        isActive: true,
      },
    }),
    prisma.user.create({
      data: {
        email: 'user@enterprise.com',
        username: 'user',
        firstName: 'Bob',
        lastName: 'User',
        password: hashedPassword,
        role: 'USER',
        department: 'Sales',
        phoneNumber: '+1234567892',
        isActive: true,
      },
    }),
  ]);

  console.log('Created users:', users.length);

  // Create products
  const products = await Promise.all([
    prisma.product.create({
      data: {
        name: 'Premium Laptop',
        description: 'High-performance laptop for enterprise use',
        sku: 'LAPTOP-001',
        category: 'Electronics',
        subcategory: 'Computers',
        price: 1299.99,
        costPrice: 899.99,
        stockQuantity: 50,
        minStockLevel: 10,
        brand: 'TechCorp',
        isActive: true,
        isFeatured: true,
      },
    }),
    prisma.product.create({
      data: {
        name: 'Wireless Mouse',
        description: 'Ergonomic wireless mouse',
        sku: 'MOUSE-001',
        category: 'Electronics',
        subcategory: 'Accessories',
        price: 29.99,
        costPrice: 15.99,
        stockQuantity: 200,
        minStockLevel: 50,
        brand: 'TechCorp',
        isActive: true,
      },
    }),
  ]);

  console.log('Created products:', products.length);

  // Create orders
  const orders = await Promise.all([
    prisma.order.create({
      data: {
        orderNumber: 'ORD-2024-001',
        userId: users[2].id,
        status: 'DELIVERED',
        totalAmount: 1329.98,
        currency: 'USD',
        orderDate: new Date('2024-01-15'),
        deliveredDate: new Date('2024-01-20'),
        items: {
          create: [
            {
              productId: products[0].id,
              productName: products[0].name,
              quantity: 1,
              unitPrice: 1299.99,
              totalPrice: 1299.99,
              sku: products[0].sku,
            },
            {
              productId: products[1].id,
              productName: products[1].name,
              quantity: 1,
              unitPrice: 29.99,
              totalPrice: 29.99,
              sku: products[1].sku,
            },
          ],
        },
      },
    }),
  ]);

  console.log('Created orders:', orders.length);

  // Create payments
  await prisma.payment.create({
    data: {
      userId: users[2].id,
      orderId: orders[0].id,
      amount: 1329.98,
      paymentMethod: 'CREDIT_CARD',
      status: 'COMPLETED',
      transactionId: 'TXN-2024-001',
      processedAt: new Date('2024-01-15'),
    },
  });

  // Create subscriptions
  await prisma.subscription.create({
    data: {
      userId: users[1].id,
      planName: 'Enterprise Pro',
      planType: 'ENTERPRISE',
      status: 'ACTIVE',
      price: 99.99,
      billingCycle: 'MONTHLY',
      renewalDate: new Date('2024-12-01'),
    },
  });

  // Create API keys
  await prisma.apiKey.create({
    data: {
      userId: users[0].id,
      name: 'Admin API Key',
      keyHash: 'hashed_api_key_here',
      keyPreview: 'ent_****_v1_secure',
      permissions: JSON.stringify(['read', 'write', 'admin']),
      rateLimit: 1000,
    },
  });

  // Create notifications
  await prisma.notification.create({
    data: {
      userId: users[2].id,
      title: 'Order Delivered',
      message: 'Your order ORD-2024-001 has been delivered successfully.',
      type: 'SUCCESS',
      channel: 'EMAIL',
    },
  });

  // Create analytics data
  await prisma.analytics.createMany({
    data: [
      {
        eventType: 'user_login',
        eventData: { ip: '192.168.1.100', browser: 'Chrome' },
        userId: users[0].id,
        ipAddress: '192.168.1.100',
        timestamp: new Date('2024-01-15T09:00:00Z'),
      },
      {
        eventType: 'user_login',
        eventData: { ip: '192.168.1.101', browser: 'Firefox' },
        userId: users[1].id,
        ipAddress: '192.168.1.101',
        timestamp: new Date('2024-01-15T10:30:00Z'),
      },
      {
        eventType: 'page_view',
        eventData: { page: '/dashboard', duration: 45 },
        userId: users[0].id,
        ipAddress: '192.168.1.100',
        timestamp: new Date(),
      },
    ],
  });

  // Create audit logs
  await prisma.auditLog.createMany({
    data: [
      {
        action: 'CREATE',
        resource: 'user',
        resourceId: users[2].id.toString(),
        userId: users[0].id,
        newValues: { username: 'user', email: 'user@enterprise.com' },
        ipAddress: '192.168.1.100',
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        timestamp: new Date('2024-01-15T09:15:00Z'),
      },
      {
        action: 'READ',
        resource: 'users',
        resourceId: 'all',
        userId: users[1].id,
        metadata: { endpoint: '/api/v1/users', method: 'GET' },
        ipAddress: '192.168.1.101',
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/121.0',
        timestamp: new Date('2024-01-16T14:00:00Z'),
      },
    ],
  });

  // Create reports
  await prisma.report.create({
    data: {
      title: 'Monthly Sales Report',
      description: 'Sales performance for January 2024',
      type: 'SALES',
      userId: users[1].id,
      data: JSON.stringify({ totalSales: 15000, orders: 45 }),
      status: 'COMPLETED',
      generatedAt: new Date(),
    },
  });

  console.log('Database seeded successfully!');
}

main()
  .catch((e) => {
    console.error(e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
