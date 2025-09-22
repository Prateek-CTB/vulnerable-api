const express = require('express');
const bodyParser = require('body-parser');
const mysql = require('mysql2/promise');
const cors = require('cors');
const axios = require('axios');

const app = express();
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

// Security Misconfiguration: overly permissive CORS, exposes all headers
app.use(cors({ origin: true, credentials: true, exposedHeaders: ['*'] }));

const PORT = process.env.PORT || 3000;

const pool = mysql.createPool({
  host: process.env.MYSQL_HOST || '127.0.0.1',
  user: process.env.MYSQL_USER || 'root',
  password: process.env.MYSQL_PASSWORD || 'example',
  database: process.env.MYSQL_DATABASE || 'vulnapp',
  waitForConnections: true,
  connectionLimit: 10
});

// Health
app.get('/health', (req, res) => res.json({ ok: true }));

// ---------------- Existing vulnerable endpoints (SQLi, XSS) ----------------

// VULN SQLi login
app.get('/login', async (req, res) => {
  const { username = '', password = '' } = req.query;
  const sql = `SELECT id, username FROM users WHERE username = '${username}' AND password = '${password}' LIMIT 1`;
  try {
    const [rows] = await pool.query(sql);
    if (rows.length > 0) return res.json({ success: true, user: rows[0]});
    res.status(401).json({ success: false });
  } catch (e) {
    res.status(500).json({ error: e.message, sql });
  }
});

// VULN SQLi search
app.get('/search', async (req, res) => {
  const { term = '' } = req.query;
  const sql = `SELECT id, username FROM users WHERE username LIKE '%${term}%'`;
  try {
    const [rows] = await pool.query(sql);
    res.json({ results: rows });
  } catch (e) {
    res.status(500).json({ error: e.message, sql });
  }
});

// Reflected XSS
app.get('/greet', (req, res) => {
  const { name = 'Guest' } = req.query;
  const html = `
    <html>
      <head><title>Greet</title></head>
      <body>
        <h1>Hello ${name}</h1>
        <p>Intentionally reflects user input.</p>
      </body>
    </html>
  `;
  res.setHeader('Content-Type', 'text/html');
  res.send(html);
});

// Stored XSS
app.post('/comment', async (req, res) => {
  const { content = '' } = req.body;
  try {
    await pool.query(`INSERT INTO comments (content) VALUES ('${content}')`);
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});
app.get('/comments', async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT content FROM comments ORDER BY id DESC');
    const items = rows.map(r => `<li>${r.content}</li>`).join('');
    const html = `
      <html>
        <head><title>Comments</title></head>
        <body>
          <h1>Comments (Stored XSS)</h1>
          <ul>${items}</ul>
        </body>
      </html>
    `;
    res.setHeader('Content-Type', 'text/html');
    res.send(html);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ---------------- OWASP API Security Top 10 ----------------

// API1: Broken Object Level Authorization (BOLA / IDOR)
// Anyone can fetch any user profile by ID without ownership checks.
app.get('/users/:id/profile', async (req, res) => {
  try {
    const [rows] = await pool.query(`SELECT id, user_id, email, ssn FROM profiles WHERE user_id = ${req.params.id}`);
    if (rows.length === 0) return res.status(404).json({ error: 'not found' });
    res.json(rows[0]);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// API2: Broken Authentication
// Predictable, non-expiring "token" and weak password check.
app.post('/auth/login', async (req, res) => {
  const { username = '', password = '' } = req.body;
  try {
    const [rows] = await pool.query(`SELECT id, username, role FROM users WHERE username='${username}' AND password='${password}' LIMIT 1`);
    if (rows.length === 0) return res.status(401).json({ error: 'invalid' });
    const token = `token-${username}`; // predictable token
    await pool.query(`UPDATE users SET token='${token}' WHERE id=${rows[0].id}`);
    res.json({ token, user: rows[0] });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});
// Reads token from query/header/body; no signature/expiry/rotation.
app.get('/auth/me', async (req, res) => {
  const token = req.query.token || req.headers['x-token'] || req.body?.token || '';
  try {
    const [rows] = await pool.query(`SELECT id, username, role FROM users WHERE token='${token}' LIMIT 1`);
    if (rows.length === 0) return res.status(401).json({ error: 'invalid token' });
    res.json(rows[0]);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// API3: Broken Object Property Level Authorization (Mass Assignment)
// Directly applies body to users row; lets clients escalate role or set token.
app.put('/users/:id', async (req, res) => {
  try {
    const fields = Object.entries(req.body).map(([k, v]) => `${k}='${v}'`).join(', ');
    await pool.query(`UPDATE users SET ${fields} WHERE id=${req.params.id}`);
    const [rows] = await pool.query(`SELECT id, username, role, password, token FROM users WHERE id=${req.params.id}`);
    res.json({ updated: rows[0] });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// API4: Unrestricted Resource Consumption
// Returns unpaginated full table and supports expensive "size" to burn CPU.
app.get('/reports/heavy', async (req, res) => {
  const size = parseInt(req.query.size || '500000', 10); // large default
  let total = 0;
  for (let i = 0; i < size; i++) total += Math.sqrt(i); // CPU burn
  try {
    const [users] = await pool.query('SELECT * FROM users'); // no pagination
    res.json({ total, usersCount: users.length, users});
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// API5: Broken Function Level Authorization
// Admin-only stats exposed without checking role.
app.get('/admin/stats', async (req, res) => {
  try {
    const [[u]] = await pool.query('SELECT COUNT(*) AS users FROM users');
    const [[c]] = await pool.query('SELECT COUNT(*) AS comments FROM comments');
    res.json({ users: u.users, comments: c.comments });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// API6: Unrestricted Access to Sensitive Business Flows
// Password reset without verification/OTP/email.
app.post('/password/reset', async (req, res) => {
  const { username = '', newPassword = 'Password123!' } = req.body;
  try {
    await pool.query(`UPDATE users SET password='${newPassword}' WHERE username='${username}'`);
    res.json({ ok: true});
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// API7: Server-Side Request Forgery (SSRF)
// Fetches arbitrary URL and returns body.
app.get('/fetch', async (req, res) => {
  const { url = '' } = req.query;
  try {
    const r = await axios.get(url, { validateStatus: () => true });
    res.status(r.status).send(r.data);
  } catch (e) {
    res.status(500).json({ error: e.message});
  }
});

// API8: Security Misconfiguration
// Exposes config and enables debug-triggered stack traces.
app.get('/config', (req, res) => {
  res.json({
    env: {
      MYSQL_HOST: process.env.MYSQL_HOST,
      MYSQL_USER: process.env.MYSQL_USER,
      MYSQL_PASSWORD: process.env.MYSQL_PASSWORD,
      MYSQL_DATABASE: process.env.MYSQL_DATABASE
    }
  });
});
// Global error route that leaks stacks when debug=1
app.get('/boom', (_req, _res) => {
  throw new Error('Debug stack leak example');
});
app.use((err, req, res, _next) => {
  const debug = req.query.debug === '1';
  res.status(500).json({ error: debug ? err.stack : err.message});
});

// API9: Improper Inventory Management
// Old v1 endpoint still present exposing sensitive fields.
app.get('/v1/users', async (_req, res) => {
  try {
    const [rows] = await pool.query('SELECT id, username, password, role, token FROM users');
    res.json({ version: 'v1', users: rows});
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});
// Newer v2 (still intentionally leaky but less)
app.get('/v2/users', async (_req, res) => {
  try {
    const [rows] = await pool.query('SELECT id, username, role FROM users');
    res.json({ version: 'v2', users: rows });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// API10: Unsafe Consumption of APIs
// Trusts external JSON to drive business logic without validation.
app.get('/price', async (req, res) => {
  const { source } = req.query; // attacker-controlled external API
  try {
    const r = await axios.get(source, { timeout: 5000, validateStatus: () => true });
    const data = r.data || {};
    // Trusts partner-provided fields blindly
    const base = Number(data.basePrice || 100);
    const discount = Number(data.discount || 0);
    const isVip = data.isVip === true || data.isVip === 'true';
    const final = isVip ? base * (1 - discount) : base;
    res.json({ base, discount, isVip, final});
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.listen(PORT, () => {
  console.log(`Vulnerable API listening on port ${PORT}`);
});

// ========== ADDITIONAL COMPLEX VULNERABILITIES ==========

// COMPLEX XSS 1: DOM-based XSS with URL fragment manipulation
app.get('/dashboard', (req, res) => {
  const { section = 'overview' } = req.query;
  const html = `
    <html>
      <head><title>Dashboard</title></head>
      <body>
        <h1>User Dashboard</h1>
        <div id="content">
          <script>
            // Vulnerable: Directly uses URL fragment without validation
            const fragment = window.location.hash.substring(1);
            document.getElementById('content').innerHTML = 
              '<h2>Section: ' + fragment + '</h2><p>Loading content for: ' + fragment + '</p>';
          </script>
        </div>
        <p>Try: /dashboard#<script>alert('DOM XSS')</script></p>
      </body>
    </html>
  `;
  res.setHeader('Content-Type', 'text/html');
  res.send(html);
});

// COMPLEX XSS 2: Stored XSS with JSON injection and nested contexts
app.post('/api/notifications', async (req, res) => {
  const { title, message, priority = 'normal' } = req.body;
  try {
    // Vulnerable: Stores JSON directly without sanitization
    const notification = JSON.stringify({ title, message, priority, timestamp: new Date() });
    await pool.query(`INSERT INTO notifications (data) VALUES ('${notification}')`);
    res.json({ success: true });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/notifications', async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT data FROM notifications ORDER BY id DESC LIMIT 10');
    const notifications = rows.map(r => JSON.parse(r.data));
    res.json({ notifications });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// COMPLEX XSS 3: Reflected XSS with multiple encoding bypasses
app.get('/search/advanced', (req, res) => {
  const { q = '', filters = '{}', sort = 'relevance' } = req.query;
  
  // Vulnerable: Multiple encoding contexts without proper sanitization
  const html = `
    <html>
      <head><title>Advanced Search</title></head>
      <body>
        <h1>Search Results</h1>
        <div class="query">Query: ${q}</div>
        <div class="filters">Filters: ${filters}</div>
        <div class="sort">Sort: ${sort}</div>
        <script>
          // Additional XSS vector in JavaScript context
          var searchQuery = "${q}";
          var searchFilters = ${filters};
          document.write('<p>Searching for: ' + searchQuery + '</p>');
        </script>
        <p>Try: ?q=<img src=x onerror=alert('Multi-context XSS')>&filters={"x":"<script>alert('JSON XSS')</script>"}</p>
      </body>
    </html>
  `;
  res.setHeader('Content-Type', 'text/html');
  res.send(html);
});

// COMPLEX SQL INJECTION 1: Time-based blind SQL injection with stacked queries
app.get('/api/orders', async (req, res) => {
  const { userId, status = 'active' } = req.query;
  try {
    // Vulnerable: Allows stacked queries and time-based injection
    const sql = `SELECT * FROM orders WHERE user_id = ${userId} AND status = '${status}'`;
    const [rows] = await pool.query(sql);
    
    // Additional vulnerability: Returns SQL query in response
    res.json({ 
      orders: rows, 
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// COMPLEX SQL INJECTION 2: Union-based injection with information schema
app.get('/api/products', async (req, res) => {
  const { category = '', limit = 10 } = req.query;
  try {
    // Vulnerable: Union injection with information schema access
    const sql = `SELECT id, name, price FROM products WHERE category LIKE '%${category}%' LIMIT ${limit}`;
    const [rows] = await pool.query(sql);
    res.json({ 
      products: rows, 
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// COMPLEX SQL INJECTION 3: Second-order SQL injection with stored procedures
app.post('/api/reviews', async (req, res) => {
  const { productId, rating, comment } = req.body;
  try {
    // Vulnerable: Stores user input that will be used in later queries
    await pool.query(`INSERT INTO reviews (product_id, rating, comment) VALUES (${productId}, ${rating}, '${comment}')`);
    res.json({ success: true });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/reviews/summary', async (req, res) => {
  const { productId } = req.query;
  try {
    // Vulnerable: Uses previously stored data in new query (second-order injection)
    const [reviews] = await pool.query(`SELECT comment FROM reviews WHERE product_id = ${productId}`);
    const [summary] = await pool.query(`SELECT AVG(rating) as avg_rating FROM reviews WHERE product_id = ${productId}`);
    
    // Additional vulnerability: Executes dynamic SQL based on stored comments
    const dynamicQuery = `SELECT COUNT(*) as total FROM reviews WHERE comment LIKE '%${reviews[0]?.comment || ''}%'`;
    const [count] = await pool.query(dynamicQuery);
    
    res.json({ 
      summary, 
      total: count[0].total
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// COMPLEX IDOR 1: Horizontal privilege escalation with role inheritance
app.get('/api/teams/:teamId/members', async (req, res) => {
  const { teamId } = req.params;
  const { userId } = req.query; // Should be from auth, but vulnerable
  
  try {
    // Vulnerable: No proper team membership verification
    const [members] = await pool.query(`
      SELECT u.id, u.username, u.role, tm.role as team_role 
      FROM users u 
      JOIN team_members tm ON u.id = tm.user_id 
      WHERE tm.team_id = ${teamId}
    `);
    
    // Additional vulnerability: Returns sensitive team data
    const [teamInfo] = await pool.query(`SELECT * FROM teams WHERE id = ${teamId}`);
    
    res.json({ 
      team: teamInfo[0], 
      members
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// COMPLEX IDOR 2: Vertical privilege escalation with admin impersonation
app.get('/api/admin/users/:targetUserId/impersonate', async (req, res) => {
  const { targetUserId } = req.params;
  const { adminUserId } = req.query; // Should be from JWT, but vulnerable
  
  try {
    // Vulnerable: No proper admin role verification
    const [targetUser] = await pool.query(`SELECT * FROM users WHERE id = ${targetUserId}`);
    const [adminUser] = await pool.query(`SELECT * FROM users WHERE id = ${adminUserId}`);
    
    if (targetUser.length === 0) {
      return res.status(404).json({ error: 'Target user not found' });
    }
    
    // Generate impersonation token (vulnerable)
    const impersonationToken = `impersonate-${targetUserId}-${adminUserId}`;
    
    res.json({ 
      impersonationToken,
      targetUser: targetUser[0],
      adminUser: adminUser[0]
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// COMPLEX IDOR 3: Resource enumeration with pagination bypass
app.get('/api/documents', async (req, res) => {
  const { page = 1, limit = 10, userId } = req.query;
  
  try {
    // Vulnerable: No ownership check, allows enumeration of all documents
    const offset = (page - 1) * limit;
    const [documents] = await pool.query(`
      SELECT d.id, d.title, d.owner_id, d.created_at, u.username as owner_name
      FROM documents d 
      JOIN users u ON d.owner_id = u.id 
      ${userId ? `WHERE d.owner_id = ${userId}` : ''}
      ORDER BY d.id 
      LIMIT ${limit} OFFSET ${offset}
    `);
    
    // Additional vulnerability: Returns total count (helps enumeration)
    const [count] = await pool.query(`SELECT COUNT(*) as total FROM documents ${userId ? `WHERE owner_id = ${userId}` : ''}`);
    
    res.json({ 
      documents,
      pagination: {
        page: parseInt(page),
        limit: parseInt(limit),
        total: count[0].total,
        hasMore: (offset + documents.length) < count[0].total
      }
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// COMPLEX VULNERABILITY: Insecure Deserialization with prototype pollution
app.post('/api/settings', async (req, res) => {
  const { userId, settings } = req.body;
  
  try {
    // Vulnerable: Direct deserialization without validation
    const settingsObj = typeof settings === 'string' ? JSON.parse(settings) : settings;
    
    // Additional vulnerability: Prototype pollution possible
    const mergedSettings = Object.assign({}, settingsObj);
    
    // Store settings (vulnerable to prototype pollution)
    const settingsJson = JSON.stringify(mergedSettings);
    await pool.query(`INSERT INTO user_settings (user_id, settings) VALUES (${userId}, '${settingsJson}') ON DUPLICATE KEY UPDATE settings = '${settingsJson}'`);
    
    res.json({ 
      success: true, 
      settings: mergedSettings
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// Additional endpoint to demonstrate prototype pollution effects
app.get('/api/settings/:userId', async (req, res) => {
  const { userId } = req.params;
  
  try {
    const [rows] = await pool.query(`SELECT settings FROM user_settings WHERE user_id = ${userId}`);
    if (rows.length === 0) {
      return res.json({ settings: {}});
    }
    
    const settings = JSON.parse(rows[0].settings);
    res.json({ 
      settings,
      isAdmin: settings.isAdmin || false
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});
