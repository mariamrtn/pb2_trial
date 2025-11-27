# main.py

import psycopg2
from psycopg2 import IntegrityError, DatabaseError
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel
import bcrypt # Hashing


#Step1: Configure database
# Parameters to connect
DB_CONFIG = {
    'host': 'localhost',
    'database': 'web_auth_db',
    'user': 'postgres',
    'password': 'postgre',
    'port': '5432'}

app = FastAPI()

# Some functions I'll use later
def get_db_connection():
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        return conn
    except psycopg2.Error as e:
        raise Exception(f"Database error: {e}") 

def get_password_hash(password: str) -> str:
    # 1. Hashpw returns bytes
    hashed_password_bytes = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
    # 2.Decode bytes to string before storing it in the database
    return hashed_password_bytes.decode('utf-8')

def verify_password(password_bytes: bytes, hashed_password_bytes: bytes) -> bool:
    return bcrypt.checkpw(password_bytes, hashed_password_bytes)

@app.post("/signup")
def signup(usname: str, password: str):
    hashed_password = get_password_hash(password)
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        sql = "INSERT INTO users (username, password_hash) VALUES (%s, %s)"
        cur.execute(sql, (usname, hashed_password))
        
        conn.commit()
        return {"message": f"User '{usname}' registered successfully."}
        
    except IntegrityError:
        conn.rollback() 
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Error: Username '{usname}' is already taken. Please choose another."
        )

    except Exception as e:
        conn.rollback() 
        return {"message": f"An unexpected database error occurred: {e}"}
        
    finally:
        cur.close()
        conn.close()


@app.post("/login")
def login(username: str, password: str):
    hashed_password = get_password_hash(password)
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        sql = "SELECT password_hash FROM users WHERE username = %s"
        cur.execute(sql, (username,)) 
        user_record = cur.fetchone()

        if user_record is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.")

        stored_hash=user_record[0]
        password_bytes = password.encode('utf-8')
        stored_hash_bytes = stored_hash.encode('utf-8')

        if not verify_password(password_bytes, stored_hash_bytes):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.")

        return {
            "message": f"Login successful for user '{username}'!",
            "username": username,
            "token": "YOUR_GENERATED_AUTH_TOKEN"  }

    except DatabaseError as e:
        conn.rollback() 
        print(f"Database error during login: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An unexpected database error occurred.")

    finally:
        cur.close()
        conn.close()

@app.get("recommendations")
def get_recommendations(username:str, number:int):
    pass
