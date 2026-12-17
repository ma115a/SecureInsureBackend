-- SecureInsure database schema (no data). Create a fresh DB with:
--   sqlite3 SecureInsure.db < schema.sql

CREATE TABLE "user" (
	"name"	TEXT,
	"lastname"	TEXT,
	"username"	TEXT NOT NULL,
	"password"	TEXT,
	"email"	TEXT,
	PRIMARY KEY("username")
);
CREATE TABLE "role" (
	"username"	TEXT NOT NULL,
	"admin"	INTEGER NOT NULL,
	"regular"	INTEGER NOT NULL,
	PRIMARY KEY("username"),
	FOREIGN KEY("username") REFERENCES "user"("username") ON DELETE CASCADE
);
CREATE TABLE "purchased_policy" (
	"id"	INTEGER,
	"policy_number"	TEXT NOT NULL UNIQUE,
	"username"	TEXT NOT NULL,
	"policy_id"	INTEGER NOT NULL,
	"status"	TEXT DEFAULT 'ACTIVE',
	"issue_date"	TEXT DEFAULT (datetime('now')),
	"expiry_date"	TEXT NOT NULL,
	"purchase_id"	TEXT NOT NULL DEFAULT '',
	PRIMARY KEY("id" AUTOINCREMENT),
	FOREIGN KEY("policy_id") REFERENCES "policy"("id"),
	FOREIGN KEY("username") REFERENCES "user"("username")
);
CREATE TABLE "policy" (
	"id"	INTEGER NOT NULL,
	"name"	TEXT NOT NULL,
	"description"	TEXT,
	"base_price"	REAL NOT NULL,
	"base_coverage"	REAL NOT NULL,
	"type"	TEXT NOT NULL DEFAULT 'MONTHLY',
	"valid_for"	INTEGER NOT NULL DEFAULT 1,
	PRIMARY KEY("id" AUTOINCREMENT)
);
CREATE TABLE "siem" (
	"id"	INTEGER NOT NULL,
	"user"	TEXT,
	"ip"	TEXT,
	"url"	TEXT,
	"method"	TEXT,
	"severity"	TEXT,
	"details"	TEXT,
	"type"	TEXT,
	"timestamp"	TEXT,
	PRIMARY KEY("id" AUTOINCREMENT)
);
