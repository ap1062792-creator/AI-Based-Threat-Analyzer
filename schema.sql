-- Run this once in MySQL Workbench. Tables are created automatically by the app.
CREATE DATABASE IF NOT EXISTS urlshield CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE urlshield;
-- (Optional) inspect data later:
-- SELECT * FROM users;
-- SELECT id, url, verdict, safety_score, category, created_at FROM scans ORDER BY created_at DESC;
