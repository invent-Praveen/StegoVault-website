import os
from flask import Flask, render_template, request, redirect, url_for, session, send_from_directory, flash
from flask_session import Session
from stegano import lsb
from PIL import Image
import json
import numpy as np
from scipy.io import wavfile

# --- NEW IMPORTS FOR ENCRYPTION ---
from cryptography.fernet import Fernet
import hashlib
import base64
# ----------------------------------

# Define the path for the JSON database file
USER_DB_PATH = 'users.json'

# --- Simple Database Functions ---
def load_users():
    """Load users from the JSON file or return a default dict."""
    if os.path.exists(USER_DB_PATH):
        try:
            with open(USER_DB_PATH, 'r') as f:
                data = json.load(f)
                return data if isinstance(data, dict) else {}
        except (json.JSONDecodeError, EOFError):
            pass
    return {}

def save_users(users_data):
    """Save the current users dictionary to the JSON file."""
    with open(USER_DB_PATH, 'w') as f:
        json.dump(users_data, f, indent=4)
# ---------------------------------------

# --- ENCRYPTION CORE LOGIC (AES-256) ---
def derive_key(password: str) -> bytes:
    """Derive a consistent 32-byte key from a password using SHA-256."""
    key = hashlib.sha256(password.encode()).digest()
    # Fernet (which uses AES) requires the key to be URL-safe base64 encoded
    return base64.urlsafe_b64encode(key)

def encrypt_message(message: str, password: str) -> str:
    """Encrypts a message using the derived key."""
    if not password:
        raise ValueError("Password cannot be empty for encryption.")
    key = derive_key(password)
    fernet = Fernet(key)
    # Convert message to bytes, encrypt, and convert result to string
    encrypted_bytes = fernet.encrypt(message.encode())
    return encrypted_bytes.decode()

def decrypt_message(encrypted_message: str, password: str) -> str:
    """Decrypts a message using the derived key. Returns error message on failure."""
    if not password:
        raise ValueError("Password cannot be empty for decryption.")
    key = derive_key(password)
    fernet = Fernet(key)
    try:
        # Convert encrypted string to bytes, decrypt, and convert result to string
        decrypted_bytes = fernet.decrypt(encrypted_message.encode())
        return decrypted_bytes.decode()
    except Exception:
        # This exception is raised if the key is wrong or the message is corrupted
        return "[DECRYPTION FAILED: Invalid Password or Corrupted Message]"
# ---------------------------------------


# --- CONFIGURATION ---
class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'a_highly_secret_and_complex_key')
    SESSION_TYPE = 'filesystem'
    SESSION_FILE_DIR = os.path.join(os.getcwd(), 'flask_session_data')
    UPLOAD_FOLDER = os.path.join(os.getcwd(), 'uploads')
    # Allowed extensions: WAV is lossless audio, PNG/BMP are lossless images
    ALLOWED_IMAGE_EXTENSIONS = {'png', 'bmp'}
    ALLOWED_AUDIO_EXTENSIONS = {'wav'}

app = Flask(__name__)
app.config.from_object(Config)

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(app.config['SESSION_FILE_DIR'], exist_ok=True)

Session(app)
USERS = load_users()


# --- AUDIO STEGANOGRAPHY CORE LOGIC ---

def message_to_binary(message):
    message_with_delimiter = message + '###'
    binary_message = ''.join(format(ord(i), '08b') for i in message_with_delimiter)
    return binary_message

def binary_to_message(binary_string):
    message = ""
    delimiter_binary = '001000110010001100100011'

    if delimiter_binary in binary_string:
        binary_string = binary_string.split(delimiter_binary)[0]

    for i in range(0, len(binary_string) - 7, 8):
        byte = binary_string[i:i+8]
        message += chr(int(byte, 2))
    return message


def embed_message_in_wav(wav_path, message, output_path):
    sample_rate, audio_data = wavfile.read(wav_path)
    audio_array = audio_data.flatten()
    binary_message = message_to_binary(message)
    message_length = len(binary_message)

    if message_length > audio_array.size:
        raise ValueError("Message is too long for the audio file capacity.")

    for i in range(message_length):
        audio_array[i] = audio_array[i] & 254
        if binary_message[i] == '1':
            audio_array[i] = audio_array[i] | 1

    if audio_data.ndim == 2:
        stego_audio_data = audio_array.reshape(audio_data.shape)
    else:
        stego_audio_data = audio_array.astype(audio_data.dtype)

    wavfile.write(output_path, sample_rate, stego_audio_data)


def extract_message_from_wav(wav_path):
    sample_rate, audio_data = wavfile.read(wav_path)
    audio_array = audio_data.flatten()

    binary_message = ""
    delimiter_binary = '001000110010001100100011'

    for sample in audio_array:
        bit = str(sample & 1)
        binary_message += bit

        if len(binary_message) >= len(delimiter_binary) and binary_message[-len(delimiter_binary):] == delimiter_binary:
            break

    extracted_message = binary_to_message(binary_message)
    return extracted_message.strip()

# --- END AUDIO STEGANOGRAPHY CORE LOGIC ---


# --- HELPER FUNCTIONS (UNCHANGED) ---
def is_logged_in():
    return 'user_id' in session

def allowed_file(filename, allowed_extensions):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in allowed_extensions

def get_user_files():
    if not is_logged_in():
        return [], []

    username_prefix = session.get('username', 'default') + '_'
    all_files = os.listdir(app.config['UPLOAD_FOLDER'])

    image_files = []
    audio_files = []

    for filename in all_files:
        if filename.startswith(username_prefix):
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)

            file_info = {
                'name': filename,
                'size': f"{os.path.getsize(file_path) / 1024:.2f} KB"
            }

            ext = filename.rsplit('.', 1)[1].lower()
            if ext in app.config['ALLOWED_IMAGE_EXTENSIONS']:
                image_files.append(file_info)
            elif ext in app.config['ALLOWED_AUDIO_EXTENSIONS']:
                audio_files.append(file_info)

    return image_files, audio_files

# --- AUTHENTICATION & MAIN ROUTES (UNCHANGED) ---

@app.route('/login', methods=['GET', 'POST'])
def login():
    if is_logged_in():
        return redirect(url_for('home'))

    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        user = USERS.get(email)

        if user and user['password'] == password:
            session['user_id'] = email
            session['username'] = user['username']
            flash('Login successful!', 'success')
            return redirect(url_for('home'))
        else:
            flash('Invalid email or password.', 'error')

    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if is_logged_in():
        return redirect(url_for('home'))

    if request.method == 'POST':
        email = request.form.get('email')
        username = request.form.get('username')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')

        if USERS.get(email):
            flash('Email already registered.', 'error')
        elif password != confirm_password:
            flash('Passwords do not match.', 'error')
        else:
            USERS[email] = {"password": password, "username": username}
            save_users(USERS)

            session['user_id'] = email
            session['username'] = username
            flash('Registration successful! You are now logged in.', 'success')
            return redirect(url_for('home'))

    return render_template('register.html')

@app.route('/logout')
def logout():
    session.pop('user_id', None)
    session.pop('username', None)
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

@app.route('/')
def index():
    if not is_logged_in():
        return redirect(url_for('login'))
    return redirect(url_for('home'))

@app.route('/home')
def home():
    if not is_logged_in():
        return redirect(url_for('login'))
    return render_template('index.html', active_page='home')

@app.route('/images')
def images():
    if not is_logged_in():
        return redirect(url_for('login'))

    image_files, _ = get_user_files()

    extracted_message = request.args.get('extracted_message')
    download_file = request.args.get('download_file')

    return render_template(
        'images.html',
        active_page='images',
        image_files=image_files,
        extracted_message=extracted_message,
        download_file=download_file
    )

@app.route('/audios')
def audios():
    if not is_logged_in():
        return redirect(url_for('login'))

    _, audio_files = get_user_files()

    extracted_message = request.args.get('extracted_message')
    download_file = request.args.get('download_file')

    return render_template(
        'audios.html',
        active_page='audios',
        audio_files=audio_files,
        extracted_message=extracted_message,
        download_file=download_file
    )

@app.route('/settings')
def settings():
    if not is_logged_in():
        return redirect(url_for('login'))
    return render_template('settings.html', active_page='settings')

@app.route('/about')
def about():
    if not is_logged_in():
        return redirect(url_for('login'))
    return render_template('about.html', active_page='about')

# --- STEGANOGRAPHY LOGIC (IMAGE) ---

@app.route('/handle_image_stego', methods=['POST'])
def handle_image_stego():
    if not is_logged_in():
        return redirect(url_for('login'))

    action = request.form.get('action')
    username_prefix = session.get('username', 'default') + '_'
    temp_path = None

    try:
        # Get password for both actions
        password = request.form.get('password')
        if not password:
            flash('Password field is required for both embedding and extraction.', 'error')
            return redirect(url_for('images'))

        if action == 'embed':
            cover_file = request.files.get('cover_file')
            secret_text = request.form.get('secret_text')
            output_filename = request.form.get('output_filename')

            if not cover_file or not secret_text or not output_filename:
                flash('Missing required file or text for embedding.', 'error')
                return redirect(url_for('images'))

            if not allowed_file(cover_file.filename, app.config['ALLOWED_IMAGE_EXTENSIONS']):
                flash('Invalid cover file type. Only PNG and BMP are supported.', 'error')
                return redirect(url_for('images'))

            if not output_filename.lower().endswith(tuple(app.config['ALLOWED_IMAGE_EXTENSIONS'])):
                flash('Output filename must end with .png or .bmp.', 'error')
                return redirect(url_for('images'))

            # 1. ENCRYPT MESSAGE using AES and Password
            encrypted_text = encrypt_message(secret_text, password)

            # Save cover file temporarily and convert to RGB
            temp_path = os.path.join(app.config['UPLOAD_FOLDER'], 'temp_' + cover_file.filename)
            cover_file.save(temp_path)
            img = Image.open(temp_path).convert('RGB')
            img.save(temp_path)

            # 2. Perform Embedding on ENCRYPTED text
            secret = lsb.hide(temp_path, encrypted_text)

            # Save the embedded file
            final_output_filename = username_prefix + output_filename
            final_output_path = os.path.join(app.config['UPLOAD_FOLDER'], final_output_filename)
            secret.save(final_output_path)

            flash(f'Message successfully encrypted and embedded in {output_filename}!', 'success')
            return redirect(url_for('images', download_file=final_output_filename))

        elif action == 'extract':
            embedded_file = request.files.get('embedded_file')

            if not embedded_file:
                flash('Missing required file for extraction.', 'error')
                return redirect(url_for('images'))

            if not allowed_file(embedded_file.filename, app.config['ALLOWED_IMAGE_EXTENSIONS']):
                flash('Invalid embedded file type. Only PNG and BMP are supported.', 'error')
                return redirect(url_for('images'))

            # Save embedded file temporarily and convert to RGB
            temp_path = os.path.join(app.config['UPLOAD_FOLDER'], 'temp_' + embedded_file.filename)
            embedded_file.save(temp_path)
            img = Image.open(temp_path).convert('RGB')
            img.save(temp_path)

            # 1. Perform LSB Extraction
            extracted_encrypted_message = lsb.reveal(temp_path)

            # 2. DECRYPT MESSAGE using AES and Password
            extracted_message = decrypt_message(extracted_encrypted_message, password)
            
            # Check if decryption failed
            if extracted_message.startswith('[DECRYPTION FAILED:'):
                flash('Extraction successful, but decryption failed. Check your password.', 'error')
            else:
                flash('Extraction and decryption successful!', 'success')

            return redirect(url_for('images', extracted_message=extracted_message))

        else:
            flash('Invalid action.', 'error')

    except ValueError as e:
        flash(f'Security Error: {e}', 'error')
    except Exception as e:
        flash(f'An unexpected error occurred during image steganography: {e}', 'error')

    finally:
        # Clean up temporary file
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)

    return redirect(url_for('images'))


# --- STEGANOGRAPHY LOGIC (AUDIO) ---

@app.route('/handle_audio_stego', methods=['POST'])
def handle_audio_stego():
    if not is_logged_in():
        return redirect(url_for('login'))

    action = request.form.get('action')
    username_prefix = session.get('username', 'default') + '_'
    temp_path = None

    try:
        # Get password for both actions
        password = request.form.get('password')
        if not password:
            flash('Password field is required for both embedding and extraction.', 'error')
            return redirect(url_for('audios'))
            
        if action == 'embed':
            cover_file = request.files.get('cover_file')
            secret_text = request.form.get('secret_text')
            output_filename = request.form.get('output_filename')

            if not cover_file or not secret_text or not output_filename:
                flash('Missing required file or text for embedding.', 'error')
                return redirect(url_for('audios'))

            if not allowed_file(cover_file.filename, app.config['ALLOWED_AUDIO_EXTENSIONS']):
                flash('Invalid audio file type. Only WAV is supported.', 'error')
                return redirect(url_for('audios'))

            if not output_filename.lower().endswith('.wav'):
                flash('Output filename must end with .wav.', 'error')
                return redirect(url_for('audios'))

            # 1. ENCRYPT MESSAGE using AES and Password
            encrypted_text = encrypt_message(secret_text, password)
            
            # Save cover file temporarily
            temp_path = os.path.join(app.config['UPLOAD_FOLDER'], 'temp_' + cover_file.filename)
            cover_file.save(temp_path)

            # 2. Perform Audio Embedding on ENCRYPTED text
            final_output_filename = username_prefix + output_filename
            final_output_path = os.path.join(app.config['UPLOAD_FOLDER'], final_output_filename)

            embed_message_in_wav(temp_path, encrypted_text, final_output_path)

            flash(f'Message successfully encrypted and embedded in {output_filename}!', 'success')
            return redirect(url_for('audios', download_file=final_output_filename))

        elif action == 'extract':
            embedded_file = request.files.get('embedded_file')

            if not embedded_file:
                flash('Missing required file for extraction.', 'error')
                return redirect(url_for('audios'))

            if not allowed_file(embedded_file.filename, app.config['ALLOWED_AUDIO_EXTENSIONS']):
                flash('Invalid audio file type. Only WAV is supported.', 'error')
                return redirect(url_for('audios'))

            # Save embedded file temporarily
            temp_path = os.path.join(app.config['UPLOAD_FOLDER'], 'temp_' + embedded_file.filename)
            embedded_file.save(temp_path)

            # 1. Perform Audio LSB Extraction
            extracted_encrypted_message = extract_message_from_wav(temp_path)

            # 2. DECRYPT MESSAGE using AES and Password
            extracted_message = decrypt_message(extracted_encrypted_message, password)

            # Check if decryption failed
            if extracted_message.startswith('[DECRYPTION FAILED:'):
                flash('Extraction successful, but decryption failed. Check your password.', 'error')
            else:
                flash('Extraction and decryption successful!', 'success')
                
            return redirect(url_for('audios', extracted_message=extracted_message))

        else:
            flash('Invalid action.', 'error')

    except ValueError as e:
        flash(f'Capacity Error: {e}', 'error')
    except Exception as e:
        flash(f'An unexpected error occurred during audio steganography: {e}', 'error')

    finally:
        # Clean up temporary file
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)

    return redirect(url_for('audios'))

# --- DOWNLOAD ROUTE ---

@app.route('/uploads/<filename>')
def download_file(filename):
    if not is_logged_in():
        return redirect(url_for('login'))

    username_prefix = session.get('username', 'default') + '_'
    if not filename.startswith(username_prefix):
        flash('Access denied to this file.', 'error')
        return redirect(url_for('home'))

    return send_from_directory(app.config['UPLOAD_FOLDER'], filename, as_attachment=True)


if __name__ == '__main__':
    # When deploying, the production server (Gunicorn) will handle startup.
    # We use '0.0.0.0' and the PORT environment variable for deployability.
    app.run(debug=True, host='0.0.0.0', port=os.environ.get('PORT', 5000))