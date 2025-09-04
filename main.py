import os
import sys
import json
import hashlib
import base64
import getpass
import secrets
import string
from datetime import datetime, timedelta
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import sqlite3
import argparse
import threading
import time

author = "t.me/Bengamin_Button t.me/XillenAdapter"

class XillenPasswordManager:
    def __init__(self):
        self.database_file = 'passwords.db'
        self.config_file = 'config.json'
        self.config = {
            'master_password_hash': None,
            'encryption_key': None,
            'auto_lock_timeout': 300,
            'max_login_attempts': 3,
            'password_strength_requirements': {
                'min_length': 12,
                'require_uppercase': True,
                'require_lowercase': True,
                'require_numbers': True,
                'require_symbols': True
            },
            'backup_enabled': True,
            'backup_interval': 86400
        }
        self.statistics = {
            'passwords_stored': 0,
            'passwords_generated': 0,
            'login_attempts': 0,
            'failed_attempts': 0,
            'start_time': time.time()
        }
        self.is_locked = True
        self.last_activity = time.time()
        self.setup_database()
        self.load_config()
        self.start_auto_lock_timer()
    
    def setup_database(self):
        self.conn = sqlite3.connect(self.database_file)
        cursor = self.conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                username TEXT,
                password TEXT NOT NULL,
                url TEXT,
                notes TEXT,
                category TEXT DEFAULT 'General',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                last_used DATETIME,
                use_count INTEGER DEFAULT 0
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS categories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                description TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS security_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                description TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                ip_address TEXT
            )
        ''')
        
        self.conn.commit()
        self.create_default_categories()
    
    def create_default_categories(self):
        cursor = self.conn.cursor()
        default_categories = [
            ('General', 'Общие пароли'),
            ('Social Media', 'Социальные сети'),
            ('Email', 'Электронная почта'),
            ('Banking', 'Банковские услуги'),
            ('Work', 'Рабочие аккаунты'),
            ('Shopping', 'Покупки'),
            ('Gaming', 'Игры'),
            ('Development', 'Разработка')
        ]
        
        for name, description in default_categories:
            cursor.execute('INSERT OR IGNORE INTO categories (name, description) VALUES (?, ?)', 
                         (name, description))
        
        self.conn.commit()
    
    def load_config(self):
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    saved_config = json.load(f)
                    self.config.update(saved_config)
        except Exception as e:
            print(f"Ошибка загрузки конфигурации: {e}")
    
    def save_config(self):
        try:
            with open(self.config_file, 'w') as f:
                json.dump(self.config, f, indent=2)
        except Exception as e:
            print(f"Ошибка сохранения конфигурации: {e}")
    
    def hash_password(self, password, salt=None):
        if salt is None:
            salt = secrets.token_hex(32)
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt.encode(),
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
        return key, salt
    
    def generate_encryption_key(self, password, salt):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt.encode(),
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
        return key
    
    def encrypt_data(self, data, key):
        f = Fernet(key)
        return f.encrypt(data.encode()).decode()
    
    def decrypt_data(self, encrypted_data, key):
        f = Fernet(key)
        return f.decrypt(encrypted_data.encode()).decode()
    
    def setup_master_password(self):
        print("🔐 Настройка мастер-пароля")
        print("Мастер-пароль должен быть надежным и запоминающимся!")
        
        while True:
            master_password = getpass.getpass("Введите мастер-пароль: ")
            if not self.check_password_strength(master_password):
                print("❌ Пароль не соответствует требованиям безопасности")
                continue
            
            confirm_password = getpass.getpass("Подтвердите мастер-пароль: ")
            if master_password != confirm_password:
                print("❌ Пароли не совпадают")
                continue
            
            key, salt = self.hash_password(master_password)
            self.config['master_password_hash'] = key.decode()
            self.config['salt'] = salt
            self.config['encryption_key'] = self.generate_encryption_key(master_password, salt).decode()
            self.save_config()
            
            print("✅ Мастер-пароль установлен")
            self.is_locked = False
            self.last_activity = time.time()
            self.log_security_event('master_password_setup', 'Мастер-пароль установлен')
            break
    
    def unlock_manager(self):
        if not self.config['master_password_hash']:
            print("❌ Мастер-пароль не установлен. Сначала настройте его.")
            return False
        
        attempts = 0
        while attempts < self.config['max_login_attempts']:
            master_password = getpass.getpass("Введите мастер-пароль: ")
            
            try:
                key, _ = self.hash_password(master_password, self.config['salt'])
                if key.decode() == self.config['master_password_hash']:
                    self.config['encryption_key'] = self.generate_encryption_key(master_password, self.config['salt']).decode()
                    self.is_locked = False
                    self.last_activity = time.time()
                    self.statistics['login_attempts'] += 1
                    self.log_security_event('successful_login', 'Успешный вход в систему')
                    print("✅ Менеджер паролей разблокирован")
                    return True
                else:
                    attempts += 1
                    self.statistics['failed_attempts'] += 1
                    self.log_security_event('failed_login', f'Неудачная попытка входа ({attempts})')
                    print(f"❌ Неверный пароль. Попыток осталось: {self.config['max_login_attempts'] - attempts}")
            except Exception as e:
                attempts += 1
                print(f"❌ Ошибка: {e}")
        
        print("❌ Превышено максимальное количество попыток. Система заблокирована.")
        self.log_security_event('account_locked', 'Аккаунт заблокирован из-за превышения попыток')
        return False
    
    def lock_manager(self):
        self.is_locked = True
        self.config['encryption_key'] = None
        print("🔒 Менеджер паролей заблокирован")
        self.log_security_event('manager_locked', 'Менеджер паролей заблокирован')
    
    def check_password_strength(self, password):
        requirements = self.config['password_strength_requirements']
        
        if len(password) < requirements['min_length']:
            return False
        
        if requirements['require_uppercase'] and not any(c.isupper() for c in password):
            return False
        
        if requirements['require_lowercase'] and not any(c.islower() for c in password):
            return False
        
        if requirements['require_numbers'] and not any(c.isdigit() for c in password):
            return False
        
        if requirements['require_symbols'] and not any(c in string.punctuation for c in password):
            return False
        
        return True
    
    def generate_password(self, length=16, include_symbols=True, include_numbers=True):
        characters = string.ascii_letters
        
        if include_numbers:
            characters += string.digits
        
        if include_symbols:
            characters += string.punctuation
        
        password = ''.join(secrets.choice(characters) for _ in range(length))
        self.statistics['passwords_generated'] += 1
        return password
    
    def add_password(self, title, username, password, url=None, notes=None, category='General'):
        if self.is_locked:
            print("❌ Менеджер заблокирован")
            return False
        
        try:
            encrypted_password = self.encrypt_data(password, self.config['encryption_key'])
            
            cursor = self.conn.cursor()
            cursor.execute('''
                INSERT INTO passwords (title, username, password, url, notes, category)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (title, username, encrypted_password, url, notes, category))
            
            self.conn.commit()
            self.statistics['passwords_stored'] += 1
            self.log_security_event('password_added', f'Добавлен пароль: {title}')
            print(f"✅ Пароль добавлен: {title}")
            return True
            
        except Exception as e:
            print(f"❌ Ошибка добавления пароля: {e}")
            return False
    
    def get_password(self, title):
        if self.is_locked:
            print("❌ Менеджер заблокирован")
            return None
        
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT username, password, url, notes, category, last_used, use_count
                FROM passwords WHERE title = ?
            ''', (title,))
            
            result = cursor.fetchone()
            if result:
                username, encrypted_password, url, notes, category, last_used, use_count = result
                decrypted_password = self.decrypt_data(encrypted_password, self.config['encryption_key'])
                
                cursor.execute('''
                    UPDATE passwords 
                    SET last_used = CURRENT_TIMESTAMP, use_count = use_count + 1
                    WHERE title = ?
                ''', (title,))
                self.conn.commit()
                
                self.last_activity = time.time()
                return {
                    'title': title,
                    'username': username,
                    'password': decrypted_password,
                    'url': url,
                    'notes': notes,
                    'category': category,
                    'last_used': last_used,
                    'use_count': use_count + 1
                }
            else:
                print(f"❌ Пароль не найден: {title}")
                return None
                
        except Exception as e:
            print(f"❌ Ошибка получения пароля: {e}")
            return None
    
    def list_passwords(self, category=None):
        if self.is_locked:
            print("❌ Менеджер заблокирован")
            return []
        
        try:
            cursor = self.conn.cursor()
            if category:
                cursor.execute('''
                    SELECT title, username, url, category, created_at, last_used, use_count
                    FROM passwords WHERE category = ? ORDER BY title
                ''', (category,))
            else:
                cursor.execute('''
                    SELECT title, username, url, category, created_at, last_used, use_count
                    FROM passwords ORDER BY title
                ''')
            
            results = cursor.fetchall()
            self.last_activity = time.time()
            return results
            
        except Exception as e:
            print(f"❌ Ошибка получения списка паролей: {e}")
            return []
    
    def update_password(self, title, new_password=None, new_username=None, new_url=None, new_notes=None):
        if self.is_locked:
            print("❌ Менеджер заблокирован")
            return False
        
        try:
            cursor = self.conn.cursor()
            updates = []
            params = []
            
            if new_password:
                encrypted_password = self.encrypt_data(new_password, self.config['encryption_key'])
                updates.append('password = ?')
                params.append(encrypted_password)
            
            if new_username:
                updates.append('username = ?')
                params.append(new_username)
            
            if new_url:
                updates.append('url = ?')
                params.append(new_url)
            
            if new_notes:
                updates.append('notes = ?')
                params.append(new_notes)
            
            if updates:
                updates.append('updated_at = CURRENT_TIMESTAMP')
                params.append(title)
                
                query = f"UPDATE passwords SET {', '.join(updates)} WHERE title = ?"
                cursor.execute(query, params)
                self.conn.commit()
                
                self.log_security_event('password_updated', f'Обновлен пароль: {title}')
                print(f"✅ Пароль обновлен: {title}")
                return True
            else:
                print("❌ Нечего обновлять")
                return False
                
        except Exception as e:
            print(f"❌ Ошибка обновления пароля: {e}")
            return False
    
    def delete_password(self, title):
        if self.is_locked:
            print("❌ Менеджер заблокирован")
            return False
        
        try:
            cursor = self.conn.cursor()
            cursor.execute('DELETE FROM passwords WHERE title = ?', (title,))
            
            if cursor.rowcount > 0:
                self.conn.commit()
                self.log_security_event('password_deleted', f'Удален пароль: {title}')
                print(f"✅ Пароль удален: {title}")
                return True
            else:
                print(f"❌ Пароль не найден: {title}")
                return False
                
        except Exception as e:
            print(f"❌ Ошибка удаления пароля: {e}")
            return False
    
    def search_passwords(self, query):
        if self.is_locked:
            print("❌ Менеджер заблокирован")
            return []
        
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT title, username, url, category, created_at, last_used, use_count
                FROM passwords 
                WHERE title LIKE ? OR username LIKE ? OR url LIKE ? OR notes LIKE ?
                ORDER BY title
            ''', (f'%{query}%', f'%{query}%', f'%{query}%', f'%{query}%'))
            
            results = cursor.fetchall()
            self.last_activity = time.time()
            return results
            
        except Exception as e:
            print(f"❌ Ошибка поиска: {e}")
            return []
    
    def get_categories(self):
        try:
            cursor = self.conn.cursor()
            cursor.execute('SELECT name, description FROM categories ORDER BY name')
            return cursor.fetchall()
        except Exception as e:
            print(f"❌ Ошибка получения категорий: {e}")
            return []
    
    def add_category(self, name, description):
        try:
            cursor = self.conn.cursor()
            cursor.execute('INSERT INTO categories (name, description) VALUES (?, ?)', (name, description))
            self.conn.commit()
            print(f"✅ Категория добавлена: {name}")
            return True
        except sqlite3.IntegrityError:
            print(f"❌ Категория уже существует: {name}")
            return False
        except Exception as e:
            print(f"❌ Ошибка добавления категории: {e}")
            return False
    
    def log_security_event(self, event_type, description):
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
                INSERT INTO security_log (event_type, description)
                VALUES (?, ?)
            ''', (event_type, description))
            self.conn.commit()
        except Exception as e:
            print(f"Ошибка логирования: {e}")
    
    def get_security_log(self, limit=50):
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT event_type, description, timestamp
                FROM security_log
                ORDER BY timestamp DESC
                LIMIT ?
            ''', (limit,))
            return cursor.fetchall()
        except Exception as e:
            print(f"❌ Ошибка получения лога безопасности: {e}")
            return []
    
    def start_auto_lock_timer(self):
        def auto_lock():
            while True:
                time.sleep(60)
                if not self.is_locked and time.time() - self.last_activity > self.config['auto_lock_timeout']:
                    self.lock_manager()
        
        timer_thread = threading.Thread(target=auto_lock, daemon=True)
        timer_thread.start()
    
    def backup_data(self):
        if not self.config['backup_enabled']:
            return
        
        try:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            backup_file = f'backup_{timestamp}.db'
            
            import shutil
            shutil.copy2(self.database_file, backup_file)
            
            print(f"✅ Резервная копия создана: {backup_file}")
            self.log_security_event('backup_created', f'Создана резервная копия: {backup_file}')
            
        except Exception as e:
            print(f"❌ Ошибка создания резервной копии: {e}")
    
    def get_statistics(self):
        uptime = time.time() - self.statistics['start_time']
        hours = int(uptime // 3600)
        minutes = int((uptime % 3600) // 60)
        
        cursor = self.conn.cursor()
        cursor.execute('SELECT COUNT(*) FROM passwords')
        total_passwords = cursor.fetchone()[0]
        
        cursor.execute('SELECT COUNT(*) FROM categories')
        total_categories = cursor.fetchone()[0]
        
        return {
            **self.statistics,
            'uptime': f'{hours}ч {minutes}м',
            'total_passwords': total_passwords,
            'total_categories': total_categories,
            'is_locked': self.is_locked
        }
    
    def show_statistics(self):
        stats = self.get_statistics()
        
        print(f"\n📊 Статистика менеджера паролей:")
        print(f"   Автор: {author}")
        print(f"   Время работы: {stats['uptime']}")
        print(f"   Статус: {'Заблокирован' if stats['is_locked'] else 'Разблокирован'}")
        print(f"   Паролей сохранено: {stats['total_passwords']}")
        print(f"   Паролей сгенерировано: {stats['passwords_generated']}")
        print(f"   Попыток входа: {stats['login_attempts']}")
        print(f"   Неудачных попыток: {stats['failed_attempts']}")
        print(f"   Категорий: {stats['total_categories']}")
    
    def show_menu(self):
        print(f"\n🔐 Xillen Password Manager")
        print(f"👨‍💻 Автор: {author}")
        print(f"\nОпции:")
        print(f"1. Разблокировать менеджер")
        print(f"2. Заблокировать менеджер")
        print(f"3. Добавить пароль")
        print(f"4. Получить пароль")
        print(f"5. Список паролей")
        print(f"6. Обновить пароль")
        print(f"7. Удалить пароль")
        print(f"8. Поиск паролей")
        print(f"9. Сгенерировать пароль")
        print(f"10. Категории")
        print(f"11. Лог безопасности")
        print(f"12. Резервная копия")
        print(f"13. Статистика")
        print(f"14. Настройки")
        print(f"0. Выход")
    
    def interactive_mode(self):
        while True:
            self.show_menu()
            choice = input("\nВыберите опцию: ").strip()
            
            try:
                if choice == '1':
                    if not self.config['master_password_hash']:
                        self.setup_master_password()
                    else:
                        self.unlock_manager()
                
                elif choice == '2':
                    self.lock_manager()
                
                elif choice == '3':
                    if not self.is_locked:
                        title = input("Название: ")
                        username = input("Имя пользователя: ")
                        password = input("Пароль (или Enter для генерации): ")
                        if not password:
                            length = int(input("Длина пароля (по умолчанию 16): ") or 16)
                            password = self.generate_password(length)
                            print(f"Сгенерированный пароль: {password}")
                        url = input("URL (необязательно): ")
                        notes = input("Заметки (необязательно): ")
                        category = input("Категория (по умолчанию General): ") or 'General'
                        self.add_password(title, username, password, url, notes, category)
                    else:
                        print("❌ Менеджер заблокирован")
                
                elif choice == '4':
                    if not self.is_locked:
                        title = input("Название пароля: ")
                        password_data = self.get_password(title)
                        if password_data:
                            print(f"\n📋 Данные пароля:")
                            print(f"   Название: {password_data['title']}")
                            print(f"   Пользователь: {password_data['username']}")
                            print(f"   Пароль: {password_data['password']}")
                            print(f"   URL: {password_data['url']}")
                            print(f"   Заметки: {password_data['notes']}")
                            print(f"   Категория: {password_data['category']}")
                            print(f"   Использований: {password_data['use_count']}")
                    else:
                        print("❌ Менеджер заблокирован")
                
                elif choice == '5':
                    if not self.is_locked:
                        category = input("Категория (или Enter для всех): ")
                        passwords = self.list_passwords(category if category else None)
                        if passwords:
                            print(f"\n📋 Список паролей:")
                            for i, (title, username, url, cat, created, last_used, use_count) in enumerate(passwords, 1):
                                print(f"{i}. {title} ({cat}) - {username}")
                                if url:
                                    print(f"   URL: {url}")
                                print(f"   Использований: {use_count}")
                        else:
                            print("Пароли не найдены")
                    else:
                        print("❌ Менеджер заблокирован")
                
                elif choice == '6':
                    if not self.is_locked:
                        title = input("Название пароля: ")
                        new_password = input("Новый пароль (или Enter для пропуска): ")
                        new_username = input("Новое имя пользователя (или Enter для пропуска): ")
                        new_url = input("Новый URL (или Enter для пропуска): ")
                        new_notes = input("Новые заметки (или Enter для пропуска): ")
                        self.update_password(title, new_password, new_username, new_url, new_notes)
                    else:
                        print("❌ Менеджер заблокирован")
                
                elif choice == '7':
                    if not self.is_locked:
                        title = input("Название пароля для удаления: ")
                        confirm = input("Вы уверены? (y/n): ")
                        if confirm.lower() == 'y':
                            self.delete_password(title)
                    else:
                        print("❌ Менеджер заблокирован")
                
                elif choice == '8':
                    if not self.is_locked:
                        query = input("Поисковый запрос: ")
                        results = self.search_passwords(query)
                        if results:
                            print(f"\n🔍 Результаты поиска:")
                            for i, (title, username, url, cat, created, last_used, use_count) in enumerate(results, 1):
                                print(f"{i}. {title} ({cat}) - {username}")
                        else:
                            print("Результаты не найдены")
                    else:
                        print("❌ Менеджер заблокирован")
                
                elif choice == '9':
                    length = int(input("Длина пароля (по умолчанию 16): ") or 16)
                    include_symbols = input("Включить символы? (y/n, по умолчанию y): ").lower() != 'n'
                    include_numbers = input("Включить цифры? (y/n, по умолчанию y): ").lower() != 'n'
                    password = self.generate_password(length, include_symbols, include_numbers)
                    print(f"Сгенерированный пароль: {password}")
                
                elif choice == '10':
                    categories = self.get_categories()
                    print(f"\n📂 Категории:")
                    for name, description in categories:
                        print(f"   {name}: {description}")
                    
                    add_new = input("\nДобавить новую категорию? (y/n): ")
                    if add_new.lower() == 'y':
                        name = input("Название категории: ")
                        description = input("Описание: ")
                        self.add_category(name, description)
                
                elif choice == '11':
                    log_entries = self.get_security_log()
                    if log_entries:
                        print(f"\n📜 Лог безопасности:")
                        for event_type, description, timestamp in log_entries:
                            print(f"   {timestamp}: {event_type} - {description}")
                    else:
                        print("Лог пуст")
                
                elif choice == '12':
                    self.backup_data()
                
                elif choice == '13':
                    self.show_statistics()
                
                elif choice == '14':
                    print(f"\n⚙️  Настройки:")
                    print(f"   Автоблокировка: {self.config['auto_lock_timeout']} сек")
                    print(f"   Максимум попыток: {self.config['max_login_attempts']}")
                    print(f"   Резервные копии: {'Включены' if self.config['backup_enabled'] else 'Отключены'}")
                    print(f"   Минимальная длина пароля: {self.config['password_strength_requirements']['min_length']}")
                
                elif choice == '0':
                    print("👋 До свидания!")
                    break
                
                else:
                    print("❌ Неверный выбор")
            
            except Exception as e:
                print(f"❌ Ошибка: {e}")

def main():
    print(author)
    
    manager = XillenPasswordManager()
    
    if len(sys.argv) > 1:
        if sys.argv[1] == 'setup':
            manager.setup_master_password()
        elif sys.argv[1] == 'unlock':
            manager.unlock_manager()
        elif sys.argv[1] == 'generate':
            length = int(sys.argv[2]) if len(sys.argv) > 2 else 16
            password = manager.generate_password(length)
            print(f"Сгенерированный пароль: {password}")
        else:
            print("Использование:")
            print("  python main.py setup")
            print("  python main.py unlock")
            print("  python main.py generate [length]")
    else:
        manager.interactive_mode()

if __name__ == "__main__":
    main()
