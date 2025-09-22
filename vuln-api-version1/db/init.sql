-- db/init.sql
CREATE DATABASE IF NOT EXISTS vulnapp;
USE vulnapp;

DROP TABLE IF EXISTS users;
CREATE TABLE users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(100) NOT NULL,
  password VARCHAR(100) NOT NULL,
  role VARCHAR(20) NOT NULL DEFAULT 'user',
  token VARCHAR(255) DEFAULT NULL
);

INSERT INTO users (username, password, role, token) VALUES
('admin', 'admin123', 'admin', NULL),
('alice', 'password1', 'user', NULL),
('bob', 'password2', 'user', NULL);

DROP TABLE IF EXISTS profiles;
CREATE TABLE profiles (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  email VARCHAR(200),
  ssn VARCHAR(20),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

INSERT INTO profiles (user_id, email, ssn) VALUES
(1, 'admin@example.com', '111-11-1111'),
(2, 'alice@example.com', '222-22-2222'),
(3, 'bob@example.com', '333-33-3333');

DROP TABLE IF EXISTS comments;
CREATE TABLE comments (
  id INT AUTO_INCREMENT PRIMARY KEY,
  content TEXT NOT NULL
);

-- Additional tables for complex vulnerabilities

DROP TABLE IF EXISTS notifications;
CREATE TABLE notifications (
  id INT AUTO_INCREMENT PRIMARY KEY,
  data TEXT NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

DROP TABLE IF EXISTS orders;
CREATE TABLE orders (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  product_id INT NOT NULL,
  status VARCHAR(50) NOT NULL,
  total DECIMAL(10,2),
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO orders (user_id, product_id, status, total) VALUES
(1, 1, 'active', 99.99),
(2, 2, 'completed', 149.99),
(3, 1, 'pending', 79.99);

DROP TABLE IF EXISTS products;
CREATE TABLE products (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(200) NOT NULL,
  category VARCHAR(100),
  price DECIMAL(10,2)
);

INSERT INTO products (id, name, category, price) VALUES
(1, 'Laptop', 'Electronics', 999.99),
(2, 'Phone', 'Electronics', 699.99),
(3, 'Book', 'Education', 29.99);

DROP TABLE IF EXISTS reviews;
CREATE TABLE reviews (
  id INT AUTO_INCREMENT PRIMARY KEY,
  product_id INT NOT NULL,
  user_id INT NOT NULL,
  rating INT,
  comment TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

DROP TABLE IF EXISTS teams;
CREATE TABLE teams (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(200) NOT NULL,
  description TEXT,
  admin_id INT NOT NULL
);

INSERT INTO teams (id, name, description, admin_id) VALUES
(1, 'Development Team', 'Main development team', 1),
(2, 'Marketing Team', 'Marketing and sales team', 2);

DROP TABLE IF EXISTS team_members;
CREATE TABLE team_members (
  id INT AUTO_INCREMENT PRIMARY KEY,
  team_id INT NOT NULL,
  user_id INT NOT NULL,
  role VARCHAR(50) NOT NULL,
  FOREIGN KEY (team_id) REFERENCES teams(id),
  FOREIGN KEY (user_id) REFERENCES users(id)
);

INSERT INTO team_members (team_id, user_id, role) VALUES
(1, 1, 'admin'),
(1, 2, 'member'),
(2, 2, 'admin'),
(2, 3, 'member');

DROP TABLE IF EXISTS documents;
CREATE TABLE documents (
  id INT AUTO_INCREMENT PRIMARY KEY,
  title VARCHAR(200) NOT NULL,
  content TEXT,
  owner_id INT NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (owner_id) REFERENCES users(id)
);

INSERT INTO documents (title, content, owner_id) VALUES
('Project Plan', 'Secret project details', 1),
('Meeting Notes', 'Internal meeting notes', 2),
('Budget Report', 'Confidential budget information', 1);

DROP TABLE IF EXISTS user_settings;
CREATE TABLE user_settings (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL UNIQUE,
  settings TEXT,
  FOREIGN KEY (user_id) REFERENCES users(id)
);
