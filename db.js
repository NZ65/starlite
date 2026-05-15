const { Pool } = require('pg');
require('dotenv').config();

const ssl = process.env.DB_SSL === 'false' ? false : { rejectUnauthorized: false };

const poolConfig = process.env.DATABASE_URL
    ? { connectionString: process.env.DATABASE_URL, ssl }
    : {
        user: process.env.DB_USER,
        host: process.env.DB_HOST,
        database: process.env.DB_NAME,
        password: process.env.DB_PASSWORD,
        port: process.env.DB_PORT,
        ssl
    };

const pool = new Pool(poolConfig);

module.exports = pool;
