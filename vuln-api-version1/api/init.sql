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
