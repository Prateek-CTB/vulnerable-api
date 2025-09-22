# Enterprise Backend API

A sophisticated, production-grade REST API designed to simulate real-world enterprise applications. This API serves as a comprehensive testing platform for automated security tools and AI agents.

## 🌟 Features

### Core Functionality
- **Multi-layer Authentication**: JWT tokens, API keys, and static bearer tokens
- **Role-Based Access Control**: Fine-grained permissions system
- **Comprehensive Business Logic**: Order management, payment processing, user lifecycle
- **Enterprise Integrations**: External service connectors and webhooks
- **Advanced Analytics**: Real-time metrics and business intelligence
- **Audit Logging**: Complete activity tracking and compliance

### API Capabilities
- **45+ REST Endpoints** across 8 major functional areas
- **OpenAPI 3.0 Specification** with interactive documentation
- **Multi-format Support**: JSON, XML, CSV data exchange
- **Advanced Rate Limiting** with configurable policies
- **Comprehensive Error Handling** with structured responses
- **Health Monitoring** with detailed system diagnostics

## 🚀 Quick Start

### Prerequisites
- Node.js 18+
- MySQL 8.0+
- npm or yarn

### Installation
```bash
# Clone the repository
git clone <repository-url>
cd enterprise-backend-api

# Install dependencies
npm install

# Configure environment
cp .env.example .env
# Edit .env with your database credentials

# Initialize database
npm run db:generate
npm run db:push
npm run db:seed

# Start the API server
npm start
```

### Verification
```bash
# Health check
curl http://localhost:3001/api/health

# Authentication test
curl -H "Authorization: Bearer ent_2024_static_api_token_v1_secure" \
  http://localhost:3001/api/v1/auth/me

# API documentation
curl http://localhost:3001/api/docs
```

## 📚 API Documentation

### Base URL
- **Development**: `http://localhost:3001`
- **Documentation**: `http://localhost:3001/api/docs`
- **Health Check**: `http://localhost:3001/api/health`

### Authentication Methods

1. **Static Bearer Token** (Testing)
   ```
   Authorization: Bearer ent_2024_static_api_token_v1_secure
   ```

2. **JWT Token** (Standard)
   ```bash
   # Login to get JWT token
   curl -X POST http://localhost:3001/api/v1/auth/login \
     -H "Content-Type: application/json" \
     -d '{"emailOrUsername": "admin@enterprise.com", "password": "password123"}'
   ```

3. **API Key** (Service-to-Service)
   ```
   X-API-Key: your-api-key-here
   ```

### Test Accounts
| Email | Password | Role | Description |
|-------|----------|------|-------------|
| admin@enterprise.com | password123 | ADMIN | Full system access |
| manager@enterprise.com | password123 | MANAGER | Management operations |
| user@enterprise.com | password123 | USER | Regular user access |

## 🏗️ Architecture

### Technology Stack
- **Runtime**: Node.js with Express.js framework
- **Database**: MySQL with Prisma ORM
- **Security**: Helmet, CORS, bcrypt, rate limiting
- **Documentation**: OpenAPI 3.0 specification
- **Testing**: Jest with supertest integration

### Project Structure
```
enterprise-backend-api/
├── 📁 prisma/              # Database schema and migrations
├── 📁 middleware/          # Authentication and security middleware
├── 📁 routes/              # API endpoint definitions
├── 📁 tests/               # Comprehensive test suites
│   ├── security/           # Security validation tests
│   ├── integration/        # End-to-end tests
│   └── performance/        # Load and stress tests
├── 📁 docs/                # API documentation
├── 📝 server.js            # Application entry point
├── 📝 .env                 # Environment configuration
└── 📝 package.json         # Dependencies and scripts
```

## 🧪 Testing Framework

### Available Test Suites
```bash
# Security vulnerability tests
npm run test:security

# Authentication security tests
npm run test:security:auth

# Authorization security tests  
npm run test:security:authz

# Performance benchmarking
npm run test:performance

# Business logic validation
npm run test:business-logic

# Complete test coverage
npm run test:full-scan
```

### Security Test Coverage
- **Authentication Vulnerabilities**: Login bypass, weak passwords, token issues
- **Authorization Flaws**: BOLA, privilege escalation, access control
- **Data Exposure**: Information disclosure, excessive data exposure
- **Business Logic**: Workflow manipulation, state validation
- **Input Validation**: Injection attacks, boundary testing
- **Rate Limiting**: Abuse testing, bypass techniques

## 🔐 Security Design

### Multi-Layer Security Architecture
1. **API Gateway Layer**: Rate limiting, CORS, security headers
2. **Authentication Layer**: Multi-method token validation
3. **Authorization Layer**: Role-based access control
4. **Business Logic Layer**: Input validation and sanitization
5. **Data Layer**: Encrypted storage and secure queries

### Comprehensive Audit System
- **Request/Response Logging**: Complete API interaction tracking
- **Security Events**: Authentication, authorization, and access violations
- **Business Activities**: Order processing, payment transactions, user management
- **Performance Metrics**: Response times, error rates, usage patterns

## 📊 Business Intelligence

### Analytics Capabilities
- **Real-time Metrics**: API performance, user activity, system health
- **Business KPIs**: Order completion rates, revenue tracking, user engagement
- **Security Intelligence**: Threat detection, anomaly identification
- **Operational Insights**: System utilization, error analysis, trend identification

### Reporting Engine
- **Automated Reports**: Scheduled business intelligence reports
- **Custom Queries**: Ad-hoc data analysis and export
- **Multiple Formats**: JSON, CSV, PDF report generation
- **Dashboard Integration**: Real-time data visualization support

## 🌐 Enterprise Integration

### External Service Connectors
- **Payment Gateways**: Multi-provider payment processing
- **Communication Services**: Email, SMS, notification systems
- **Analytics Platforms**: Third-party analytics integration
- **Webhook Support**: Real-time event notifications

### API Standards Compliance
- **REST Architecture**: RESTful endpoint design principles
- **OpenAPI 3.0**: Complete API specification and documentation
- **HTTP Standards**: Proper status codes, headers, methods
- **Data Formats**: JSON primary, XML/CSV support

## 🔧 Development & Operations

### Development Scripts
```bash
# Development server with hot reload
npm run dev

# Database operations
npm run db:generate    # Generate Prisma client
npm run db:push       # Push schema changes
npm run db:migrate    # Run migrations
npm run db:seed       # Populate with sample data
npm run db:reset      # Reset and reseed database

# Code quality
npm run lint          # Code linting
npm run format        # Code formatting
npm run audit         # Security audit
```

### Production Considerations
- **Environment Configuration**: Secure environment variable management
- **Database Security**: Connection pooling, query optimization
- **Error Handling**: Comprehensive error tracking and logging
- **Performance Monitoring**: Response time tracking, resource utilization
- **Security Hardening**: Rate limiting, input validation, secure headers

## 📋 Available Endpoints

### System & Health
- `GET /` - API root information
- `GET /api/docs` - Interactive API documentation  
- `GET /api/health` - Basic health check
- `GET /api/health/detailed` - Comprehensive system diagnostics

### Authentication & Identity
- `POST /api/v1/auth/register` - User registration
- `POST /api/v1/auth/login` - User authentication
- `POST /api/v1/auth/logout` - Session termination
- `GET /api/v1/auth/me` - Current user profile
- `POST /api/v1/auth/forgot-password` - Password reset initiation
- `POST /api/v1/auth/reset-password` - Password reset completion
- `POST /api/v1/auth/change-password` - Password modification

### User Management
- `GET /api/v1/users` - List users (paginated)
- `GET /api/v1/users/:id` - User profile details
- `PUT /api/v1/users/:id` - Update user information
- `DELETE /api/v1/users/:id` - Delete user account
- `GET /api/v1/users/:id/orders` - User order history
- `GET /api/v1/users/:id/payments` - User payment history
- `POST /api/v1/users/:id/suspend` - Suspend user account
- `GET /api/v1/users/stats/overview` - User analytics

### Product Management
- `GET /api/v1/products` - Browse product catalog
- `GET /api/v1/products/:id` - Product details
- `POST /api/v1/products` - Create new product
- `PUT /api/v1/products/:id` - Update product information
- `DELETE /api/v1/products/:id` - Remove product

### Order Processing
- `GET /api/v1/orders` - List orders
- `GET /api/v1/orders/:id` - Order details
- `POST /api/v1/orders` - Create new order
- `PUT /api/v1/orders/:id` - Update order
- `DELETE /api/v1/orders/:id` - Cancel order
- `PUT /api/v1/orders/:id/status` - Update order status
- `GET /api/v1/orders/:id/track` - Track order shipment

### Payment Processing
- `GET /api/v1/payments` - List payments
- `GET /api/v1/payments/:id` - Payment details
- `POST /api/v1/payments` - Process payment
- `POST /api/v1/payments/:id/refund` - Process refund

### Analytics & Reporting
- `GET /api/v1/analytics/events` - System events
- `GET /api/v1/analytics/metrics` - Performance metrics
- `GET /api/v1/reports` - Available reports
- `GET /api/v1/reports/:id` - Report data
- `POST /api/v1/reports/generate` - Generate custom report

### System Administration
- `GET /api/v1/admin/users` - System user management
- `GET /api/v1/admin/audit-logs` - Security audit logs
- `GET /api/v1/admin/system-stats` - System performance metrics


---

## 🔗 Links

- **API Documentation**: http://localhost:3001/api/docs
- **Health Status**: http://localhost:3001/api/health
- **OpenAPI Specification**: `/api-specification.yaml`
- **Security Documentation**: `/VULNERABILITIES.md`
- **Development Guide**: `/WARP.md`
