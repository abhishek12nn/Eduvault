#!/usr/bin/env python3
"""
Database Setup and Migration Script
This script initializes the database and applies necessary migrations.
"""

import os
import sys
import pymysql
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

# Load environment variables
load_dotenv()

def get_connection(database=None):
    """Create a MySQL connection"""
    try:
        conn = pymysql.connect(
            host=os.getenv('DB_HOST', 'localhost'),
            user=os.getenv('DB_USER', 'root'),
            password=os.getenv('DB_PASSWORD', ''),
            database=database,
            charset='utf8mb4',
            cursorclass=pymysql.cursors.DictCursor
        )
        return conn
    except pymysql.Error as e:
        print(f"❌ Database connection failed: {e}")
        sys.exit(1)

def create_database():
    """Create the database if it doesn't exist"""
    db_name = os.getenv('DB_NAME', 'db_school')
    print(f"📝 Creating database: {db_name}")
    
    conn = get_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{db_name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci")
        conn.commit()
        print(f"✅ Database '{db_name}' ready")
    except pymysql.Error as e:
        print(f"❌ Error creating database: {e}")
        sys.exit(1)
    finally:
        cursor.close()
        conn.close()

def apply_schema():
    """Apply the database schema from db_school.sql"""
    db_name = os.getenv('DB_NAME', 'db_school')
    schema_file = 'db_school.sql'
    
    if not os.path.exists(schema_file):
        print(f"❌ Schema file '{schema_file}' not found")
        sys.exit(1)
    
    print(f"📝 Applying schema from {schema_file}")
    
    conn = get_connection(db_name)
    cursor = conn.cursor()
    
    try:
        # Read and execute the SQL file
        with open(schema_file, 'r', encoding='utf-8') as f:
            sql_content = f.read()
        
        # Split by semicolon and execute each statement
        statements = sql_content.split(';')
        for statement in statements:
            statement = statement.strip()
            if statement and not statement.startswith('--'):
                try:
                    cursor.execute(statement)
                except pymysql.Error as e:
                    # Skip errors for existing tables
                    if 'already exists' not in str(e):
                        print(f"⚠️  Warning: {e}")
        
        conn.commit()
        print(f"✅ Schema applied successfully")
    except Exception as e:
        print(f"❌ Error applying schema: {e}")
        sys.exit(1)
    finally:
        cursor.close()
        conn.close()

def migrate_passwords():
    """Hash any plain text passwords in the database"""
    db_name = os.getenv('DB_NAME', 'db_school')
    print(f"📝 Migrating passwords...")
    
    conn = get_connection(db_name)
    cursor = conn.cursor()
    
    tables_to_migrate = [
        ('admin_login', 'email'),
        ('teachers', 'id'),
        ('students', 'id')
    ]
    
    migrated_count = 0
    
    try:
        for table, id_field in tables_to_migrate:
            # Check if table exists
            try:
                cursor.execute(f"SELECT * FROM {table} LIMIT 1")
                cursor.fetchall()
            except pymysql.Error:
                continue
            
            # Get all records with passwords
            cursor.execute(f"SELECT {id_field}, password FROM {table}")
            records = cursor.fetchall()
            
            for record in records:
                record_id = record[id_field]
                password = record['password']
                
                # Check if password is already hashed (hashes start with $2b$ or contain specific patterns)
                if password and not (password.startswith('$') or len(password) > 100):
                    hashed = generate_password_hash(password, method='pbkdf2:sha256')
                    cursor.execute(f"UPDATE {table} SET password=%s WHERE {id_field}=%s", (hashed, record_id))
                    migrated_count += 1
            
            conn.commit()
        
        print(f"✅ Migrated {migrated_count} passwords to secure hashes")
    except Exception as e:
        print(f"❌ Error migrating passwords: {e}")
    finally:
        cursor.close()
        conn.close()

def create_default_admin():
    """Create a default admin user if none exists"""
    db_name = os.getenv('DB_NAME', 'db_school')
    
    conn = get_connection(db_name)
    cursor = conn.cursor()
    
    try:
        # Check if admin exists
        cursor.execute("SELECT * FROM admin_login LIMIT 1")
        if cursor.fetchone():
            print("✅ Admin users already exist")
            return
        
        print("📝 Creating default admin user...")
        
        # Default admin credentials
        admin_email = "admin@school.com"
        admin_password = "admin@123"  # Should be changed on first login
        hashed_password = generate_password_hash(admin_password, method='pbkdf2:sha256')
        
        cursor.execute("""
            INSERT INTO admin_login (email, password, name, phone, gender)
            VALUES (%s, %s, %s, %s, %s)
        """, (admin_email, hashed_password, "System Admin", "0000000000", "Other"))
        
        conn.commit()
        print(f"✅ Default admin created")
        print(f"   Email: {admin_email}")
        print(f"   Password: {admin_password}")
        print(f"   ⚠️  Please change this password after first login!")
        
    except pymysql.Error as e:
        if 'Duplicate entry' not in str(e):
            print(f"⚠️  Warning: {e}")
    finally:
        cursor.close()
        conn.close()

def main():
    """Run all setup steps"""
    print("=" * 50)
    print("Flask School Management System - Database Setup")
    print("=" * 50)
    
    # Step 1: Create database
    create_database()
    
    # Step 2: Apply schema
    apply_schema()
    
    # Step 3: Migrate passwords
    migrate_passwords()
    
    # Step 4: Create default admin
    create_default_admin()
    
    print("=" * 50)
    print("✅ Database setup complete!")
    print("=" * 50)
    print("\n📌 Next steps:")
    print("1. Update .env file with correct email credentials")
    print("2. Run: python main.py")
    print("3. Access: http://127.0.0.1:5000")

if __name__ == "__main__":
    main()
