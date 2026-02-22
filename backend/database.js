const mysql = require('mysql2/promise');

const pool = mysql.createPool({
    host: 'localhost',
    user: 'root',
    password: 'Abbas@9110',
    database: 'pcap_analyzer_db',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

async function initDb() {
    try {
        // We first need to connect without a database to create it if it doesn't exist
        const connection = await mysql.createConnection({
            host: 'localhost',
            user: 'root',
            password: 'Abbas@9110'
        });
        await connection.query('CREATE DATABASE IF NOT EXISTS pcap_analyzer_db');
        await connection.end();

        console.log('Connected to MySQL database.');

        await pool.query(`CREATE TABLE IF NOT EXISTS alerts (
            id INT AUTO_INCREMENT PRIMARY KEY,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            type VARCHAR(255) NOT NULL,
            severity VARCHAR(255) NOT NULL,
            source_ip VARCHAR(255),
            target_ip VARCHAR(255),
            description TEXT
        )`);

        await pool.query(`CREATE TABLE IF NOT EXISTS stats (
            id INT AUTO_INCREMENT PRIMARY KEY,
            total_packets INT DEFAULT 0,
            analyzed_files INT DEFAULT 0
        )`);

        const [rows] = await pool.query('SELECT COUNT(*) as count FROM stats');
        if (rows[0].count === 0) {
            await pool.query('INSERT INTO stats (total_packets, analyzed_files) VALUES (0, 0)');
        }

        await pool.query(`CREATE TABLE IF NOT EXISTS connections (
            id INT AUTO_INCREMENT PRIMARY KEY,
            source_ip VARCHAR(255),
            target_ip VARCHAR(255),
            protocol VARCHAR(50),
            packet_count INT DEFAULT 1,
            UNIQUE KEY unique_conn (source_ip, target_ip, protocol)
        )`);

        await pool.query(`CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(255) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL
        )`);

        const [userRows] = await pool.query('SELECT COUNT(*) as count FROM users');
        if (userRows[0].count === 0) {
            // Note: In production we should encrypt this, but for this mock we'll use bcrypt soon.
            const bcrypt = require('bcrypt');
            const salt = await bcrypt.genSalt(10);
            const hash = await bcrypt.hash('admin123', salt);
            await pool.query('INSERT INTO users (username, password_hash) VALUES (?, ?)', ['admin', hash]);
            console.log('Created default admin user (admin/admin123)');
        }
    } catch (err) {
        console.error('Error initializing MySQL database', err.message);
        console.warn('NOTE: Ensure MySQL server is running locally on port 3306 with root user and no password.');
    }
}

initDb();

module.exports = pool;
