const fs = require('node:fs');
const path = require('node:path');
const { PGlite } = require('@electric-sql/pglite');
const { createPgConfig } = require('@electric-sql/pglite/node-postgres');
const { Pool } = require('pg');

const dataDirectory = path.resolve(process.env.FAIDROP_DATA_DIR || path.join(__dirname, 'data'));
const databaseDirectory = path.join(dataDirectory, 'database');
fs.mkdirSync(databaseDirectory, { recursive: true });

const database = new PGlite(databaseDirectory);
const pool = new Pool({ ...createPgConfig(database), max: 1 });

pool.on('error', error => {
  console.error('Unexpected local database error:', error.message);
});

const initializeDatabase = async () => {
  await database.waitReady;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY,
      role TEXT NOT NULL CHECK (role IN ('customer', 'seller', 'rider')),
      email TEXT NOT NULL,
      username TEXT,
      name TEXT NOT NULL,
      phone TEXT NOT NULL DEFAULT '',
      vehicle TEXT NOT NULL DEFAULT '',
      service_area TEXT NOT NULL DEFAULT '',
      avatar_data_url TEXT,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE UNIQUE INDEX IF NOT EXISTS accounts_role_email_unique
      ON accounts (role, lower(email));
    ALTER TABLE accounts
      ADD COLUMN IF NOT EXISTS username TEXT;
    CREATE UNIQUE INDEX IF NOT EXISTS accounts_role_username_unique
      ON accounts (role, lower(username))
      WHERE username IS NOT NULL;
    CREATE TABLE IF NOT EXISTS password_reset_tokens (
      token_hash TEXT PRIMARY KEY,
      account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL,
      used_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS password_reset_tokens_account_created
      ON password_reset_tokens (account_id, created_at DESC);
    CREATE TABLE IF NOT EXISTS rider_applications (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL,
      phone TEXT NOT NULL,
      vehicle TEXT NOT NULL,
      area TEXT NOT NULL,
      documents JSONB NOT NULL,
      confirmation TEXT NOT NULL UNIQUE,
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved')),
      notification_status JSONB NOT NULL DEFAULT '{}'::jsonb,
      submitted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      approved_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS rider_applications_status_submitted
      ON rider_applications (status, submitted_at DESC);
    CREATE TABLE IF NOT EXISTS shipments (
      id TEXT PRIMARY KEY,
      tracking_id TEXT NOT NULL UNIQUE,
      seller_id TEXT NOT NULL REFERENCES accounts(id),
      rider_id TEXT REFERENCES accounts(id),
      recipient_name TEXT NOT NULL,
      recipient_email TEXT NOT NULL,
      recipient_phone TEXT NOT NULL,
      parcel TEXT NOT NULL,
      weight NUMERIC(5, 2) NOT NULL CHECK (weight > 0 AND weight <= 30),
      pickup TEXT NOT NULL,
      delivery TEXT NOT NULL,
      delivery_option TEXT NOT NULL CHECK (delivery_option IN ('standard', 'express')),
      payment_method TEXT NOT NULL DEFAULT 'Cash on Delivery' CHECK (payment_method = 'Cash on Delivery'),
      amount NUMERIC(10, 2) NOT NULL CHECK (amount > 0),
      status TEXT NOT NULL DEFAULT 'pending_pickup' CHECK (status IN ('pending_pickup', 'accepted', 'picked_up', 'in_transit', 'delivered', 'cancelled')),
      notification_status JSONB NOT NULL DEFAULT '{}'::jsonb,
      delivery_proof_file TEXT,
      delivery_proof_mime TEXT,
      delivery_proof_size INTEGER,
      delivered_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS shipments_seller_created
      ON shipments (seller_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS shipments_rider_status
      ON shipments (rider_id, status, created_at DESC);
    CREATE TABLE IF NOT EXISTS shipment_ratings (
      id TEXT PRIMARY KEY,
      shipment_id TEXT NOT NULL UNIQUE REFERENCES shipments(id),
      customer_id TEXT NOT NULL REFERENCES accounts(id),
      rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
      comment TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE shipments
      ADD COLUMN IF NOT EXISTS notification_status JSONB NOT NULL DEFAULT '{}'::jsonb;
    ALTER TABLE shipments
      ADD COLUMN IF NOT EXISTS delivery_proof_file TEXT,
      ADD COLUMN IF NOT EXISTS delivery_proof_mime TEXT,
      ADD COLUMN IF NOT EXISTS delivery_proof_size INTEGER,
      ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ;
    ALTER TABLE accounts
      ADD COLUMN IF NOT EXISTS vehicle TEXT NOT NULL DEFAULT '',
      ADD COLUMN IF NOT EXISTS service_area TEXT NOT NULL DEFAULT '';
  `);
};

const closeDatabase = async () => {
  await pool.end();
  await database.close();
};

module.exports = { pool, initializeDatabase, closeDatabase };
