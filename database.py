
import sqlite3
import datetime

def get_db_connection():
    conn = sqlite3.connect('passwords.db')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db_connection() as conn:
        conn.execute('CREATE TABLE IF NOT EXISTS passwords ('
                     'id INTEGER PRIMARY KEY AUTOINCREMENT,'
                     'password TEXT NOT NULL,'
                     'keywords TEXT NOT NULL,'
                     'creation_date TEXT NOT NULL'
                     ')')
        conn.execute('CREATE TABLE IF NOT EXISTS keywords ('
                     'id INTEGER PRIMARY KEY AUTOINCREMENT,'
                     'keyword TEXT NOT NULL UNIQUE'
                     ')')
        conn.execute('CREATE TABLE IF NOT EXISTS routers ('
                     'id INTEGER PRIMARY KEY AUTOINCREMENT,'
                     'essid TEXT NOT NULL UNIQUE,'
                     'router_ip TEXT NOT NULL,'
                     'username TEXT NOT NULL,'
                     'password TEXT NOT NULL,'
                     'has_control INTEGER NOT NULL DEFAULT 0'
                     ')')
        conn.commit()

def add_password(password, keywords):
    with get_db_connection() as conn:
        conn.execute('INSERT INTO passwords (password, keywords, creation_date) VALUES (?, ?, ?)',
                     (password, keywords, datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()

def get_all_passwords():
    with get_db_connection() as conn:
        passwords = conn.execute('SELECT * FROM passwords ORDER BY creation_date DESC').fetchall()
        return [dict(row) for row in passwords]

def delete_password(password_id):
    with get_db_connection() as conn:
        conn.execute('DELETE FROM passwords WHERE id = ?', (password_id,))
        conn.commit()

def add_keyword(keyword):
    with get_db_connection() as conn:
        try:
            conn.execute('INSERT INTO keywords (keyword) VALUES (?)', (keyword,))
            conn.commit()
        except sqlite3.IntegrityError:
            # Keyword already exists
            pass

def get_all_keywords():
    with get_db_connection() as conn:
        keywords = conn.execute('SELECT * FROM keywords ORDER BY keyword').fetchall()
        return [dict(row) for row in keywords]

def delete_keyword(keyword_id):
    with get_db_connection() as conn:
        conn.execute('DELETE FROM keywords WHERE id = ?', (keyword_id,))
        conn.commit()

def delete_all_keywords():
    with get_db_connection() as conn:
        conn.execute('DELETE FROM keywords')
        conn.commit()

def update_keyword(keyword_id, new_keyword):
    with get_db_connection() as conn:
        conn.execute('UPDATE keywords SET keyword = ? WHERE id = ?', (new_keyword, keyword_id))
        conn.commit()

def add_router(essid, router_ip, username, password):
    with get_db_connection() as conn:
        try:
            conn.execute('INSERT INTO routers (essid, router_ip, username, password) VALUES (?, ?, ?, ?)',
                         (essid, router_ip, username, password))
            conn.commit()
        except sqlite3.IntegrityError:
            # Router with this ESSID already exists
            pass

def get_all_routers():
    with get_db_connection() as conn:
        routers = conn.execute('SELECT * FROM routers ORDER BY essid').fetchall()
        return [dict(row) for row in routers]

def get_router_by_essid(essid):
    with get_db_connection() as conn:
        router = conn.execute('SELECT * FROM routers WHERE essid = ?', (essid,)).fetchone()
        return dict(router) if router else None

def get_router_by_id(router_id):
    with get_db_connection() as conn:
        router = conn.execute('SELECT * FROM routers WHERE id = ?', (router_id,)).fetchone()
        return dict(router) if router else None


def update_router(router_id, essid, router_ip, username, password):
    with get_db_connection() as conn:
        conn.execute('UPDATE routers SET essid = ?, router_ip = ?, username = ?, password = ? WHERE id = ?',
                     (essid, router_ip, username, password, router_id))
        conn.commit()

def delete_router(router_id):
    with get_db_connection() as conn:
        conn.execute('DELETE FROM routers WHERE id = ?', (router_id,))
        conn.commit()

def update_router_control_status(essid, has_control):
    with get_db_connection() as conn:
        conn.execute('UPDATE routers SET has_control = ? WHERE essid = ?', (has_control, essid))
        conn.commit()
