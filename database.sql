CREATE DATABASE IF NOT EXISTS securebank;
USE securebank;
DROP TABLE IF EXISTS audit_log, transactions, accounts, users, settings;

CREATE TABLE users(
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(50) UNIQUE NOT NULL,
  password VARCHAR(255) NOT NULL,
  role VARCHAR(10) DEFAULT 'user',
  failed_attempts INT DEFAULT 0,
  locked TINYINT DEFAULT 0);
CREATE TABLE accounts(
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  balance DECIMAL(12,2) DEFAULT 0,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE transactions(
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  description VARCHAR(255),
  amount DECIMAL(12,2),
  created TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE audit_log(
  id INT AUTO_INCREMENT PRIMARY KEY,
  event VARCHAR(50),
  detail VARCHAR(255),
  created TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE settings(name VARCHAR(30) PRIMARY KEY, fixed TINYINT DEFAULT 0);

INSERT INTO users(username,password,role) VALUES
 ('admin','admin123','admin'),('alice','alice123','user'),('bob','bob123','user');
INSERT INTO accounts(user_id,balance) VALUES (1,50000),(2,2500),(3,1800);
INSERT INTO transactions(user_id,description,amount) VALUES
 (2,'Salary deposit',3000),(2,'Groceries',-500),(3,'Freelance payment',2000),
 (3,'Rent',-200),(1,'Opening balance',50000),(1,'Server costs',-1200);
INSERT INTO settings(name) VALUES
 ('bac'),('idor'),('crypto'),('sqli'),('xss'),('design'),('misconfig'),('components'),
 ('password'),('lockout'),('timeout'),('integrity'),('logging'),('ssrf');
