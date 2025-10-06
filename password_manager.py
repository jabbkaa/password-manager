import psycopg2
import hashlib
import os
import base64
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.fernet import Fernet
from cryptography.hazmat.backends import default_backend
import sys

def create_encryption_key(master_password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    key = kdf.derive(master_password.encode())
    return base64.urlsafe_b64encode(key)

def encrypt_password(password, key):
    fernet = Fernet(key)
    encrypted = fernet.encrypt(password.encode())
    return encrypted

def decrypt_password(encrypted_password, key):
    fernet = Fernet(key)
    decrypted = fernet.decrypt(encrypted_password)
    return decrypted.decode()

def return_salt():
    with connection_bd() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT value FROM app_config WHERE key = 'kdf_salt'")
            result = cur.fetchone()
    
    if result:
        salt = result[0]
        return bytes(salt) 
    else:
        salt = os.urandom(32)
        save_salt_to_db(salt)
        return salt

def save_salt_to_db(salt):
    with connection_bd() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO app_config (key, value) VALUES (%s, %s)",
                ('kdf_salt', salt)
            )
            conn.commit()      

def connection_bd():
    return psycopg2.connect(dbname='password_manager', user='postgres', password='296655', host='localhost')

def add_bd(service_name, password, key):
    encrypted_password = encrypt_password(password, key)
    with connection_bd() as conn:
        with conn.cursor() as cur:
             cur.execute("INSERT INTO vault_entries (service_name, encrypted_password) VALUES(%s, %s);", (service_name, encrypted_password))
        conn.commit()
    print("Запись успешно добавлена")    

def delete_service(service_name):
    with connection_bd() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM vault_entries WHERE service_name = %s RETURNING id;", (service_name,))
            deleted_id = cur.fetchone()
            
        conn.commit()
        
        if deleted_id:
            print(f"Запись {service_name} успешно удалена")
        else:
            print(f"Запись {service_name} не найдена")

def update_password(service_name, new_password, key):
    new_password_encrypted = encrypt_password(new_password, key)
    
    with connection_bd() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE vault_entries SET encrypted_password = %s WHERE service_name = %s RETURNING id", 
                (new_password_encrypted, service_name)
            )
            updated_id = cur.fetchone()
            conn.commit()
    
    if updated_id:
        print(f"Пароль для {service_name} обновлен")
    else:
        print(f"Сервис {service_name} не найден")

def look_password(service_name, key):
    with connection_bd() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM vault_entries WHERE service_name = %s", (service_name,))
            result = cur.fetchone()

    if result:
        id, service, encrypted_password = result
        if hasattr(encrypted_password, 'tobytes'):
            encrypted_password = encrypted_password.tobytes()
        elif not isinstance(encrypted_password, bytes):
            encrypted_password = bytes(encrypted_password)
            
        decrypted_password = decrypt_password(encrypted_password, key)
        print(f"Пароль для {service}: {decrypted_password}")
    else:
        print("Пароль не найден")

def look_all_password(key):
    with connection_bd() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM vault_entries")
            results = cur.fetchall()

    if not results:
        print("Нет сохраненных паролей")
        return

    print("\nВСЕ СОХРАНЕННЫЕ ПАРОЛИ:")
    
    
    for result in results:
        id, service, encrypted_password = result
        
        # Преобразуем memoryview в bytes
        if hasattr(encrypted_password, 'tobytes'):
            encrypted_password = encrypted_password.tobytes()
        elif not isinstance(encrypted_password, bytes):
            encrypted_password = bytes(encrypted_password)
            
        decrypted_password = decrypt_password(encrypted_password, key)
        print(f"{service} | {decrypted_password}")
    

def menu(key):
    while True:
        print("\nМЕНЕДЖЕР ПАРОЛЕЙ")
        print("1. Посмотреть пароль для конкретного сервиса")
        print("2. Поменять пароль для конкретного сервиса")
        print("3. Удалить сервис")
        print("4. Посмотреть все пароли")
        print("5. Добавить новую запись")
        print("0. Выйти")
        
        cmd = input("Выберите действие: ")
        
        if cmd == "1":
            name_service = input("Введите название сервиса: ")
            look_password(name_service, key)
        elif cmd == "2":
            service_name = input("Введите название сервиса: ")
            new_password = input("Введите новый пароль: ")
            update_password(service_name, new_password, key)
        elif cmd == "3":
            service_name = input("Введите название сервиса: ")
            delete_service(service_name)
        elif cmd == "4":
            look_all_password(key)
        elif cmd == "5":
            name_service = input("Введите название сервиса: ")
            new_password = input("Введите пароль: ")
            add_bd(name_service, new_password, key)
        elif cmd == "0":
            print("До свидания!")
            sys.exit(0)
        else:
            print("Неверный выбор")

def main():
    master_password = input("Введите мастер-пароль: ")
    salt = return_salt()
    key = create_encryption_key(master_password, salt)
    menu(key)

if __name__ == "__main__": 
    main() 
