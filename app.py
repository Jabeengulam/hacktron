from flask import Flask, request, render_template, redirect, url_for, flash, session
from flask_session import Session
from otp import genotp
from stoken import entoken, dntoken
from cmail import send_mail
import mysql.connector
from mysql.connector import connection

# MySQL connection
mydb = connection.MySQLConnection(user='root', password='akhynaidu', host='localhost', db='candd')

app = Flask(__name__)
app.config['SESSION_TYPE'] = 'filesystem'
Session(app)
app.secret_key = 'akhynaidu'

# -------------------------
# HOME PAGE
# -------------------------
@app.route('/')
def home():
    return render_template('home.html')

# -------------------------
# REGISTRATION ROUTES
# -------------------------
@app.route('/admin', methods=['GET', 'POST'])
def admin_register():
    if request.method == 'POST':
        email = request.form['email']
        name = request.form['name']
        password = request.form['password']

        cursor = mydb.cursor()
        cursor.execute('SELECT COUNT(*) FROM admins WHERE email=%s', [email])
        count_email = cursor.fetchone()

        if count_email[0] == 0:
            gotp = genotp()
            userdata = {
                'name': name,
                'email': email,
                'password': password,
                'role': 'admin',
                'stored_otp': gotp
            }
            subject = 'OTP Verification - Admin Registration'
            body = f'Your OTP for Admin Registration is: {gotp}'
            send_mail(to=email, subject=subject, body=body)
            flash(f'Otp has been sent to {email}')
            return redirect(url_for('otpverify', udata=entoken(userdata)))
        else:
            flash(f'{email} already exists')
    return render_template('admin.html')


@app.route('/donor', methods=['GET', 'POST'])
def donor_register():
    if request.method == 'POST':
        email = request.form['email']
        name = request.form['name']
        password = request.form['password']

        cursor = mydb.cursor()
        cursor.execute('SELECT COUNT(*) FROM donors WHERE email=%s', [email])
        count_email = cursor.fetchone()

        if count_email[0] == 0:
            gotp = genotp()
            userdata = {
                'name': name,
                'email': email,
                'password': password,
                'role': 'donor',
                'stored_otp': gotp
            }
            subject = 'OTP Verification - Donor Registration'
            body = f'Your OTP for Donor Registration is: {gotp}'
            send_mail(to=email, subject=subject, body=body)
            flash(f'Otp has been sent to {email}')
            return redirect(url_for('otpverify', udata=entoken(userdata)))
        else:
            flash(f'{email} already exists')
    return render_template('donor.html')


@app.route('/recipient', methods=['GET', 'POST'])
def recipient_register():
    if request.method == 'POST':
        email = request.form['email']
        name = request.form['name']
        password = request.form['password']

        cursor = mydb.cursor()
        cursor.execute('SELECT COUNT(*) FROM recipients WHERE email=%s', [email])
        count_email = cursor.fetchone()

        if count_email[0] == 0:
            gotp = genotp()
            userdata = {
                'name': name,
                'email': email,
                'password': password,
                'role': 'recipient',
                'stored_otp': gotp
            }
            subject = 'OTP Verification - Recipient Registration'
            body = f'Your OTP for Recipient Registration is: {gotp}'
            send_mail(to=email, subject=subject, body=body)
            flash(f'Otp has been sent to {email}')
            return redirect(url_for('otpverify', udata=entoken(userdata)))
        else:
            flash(f'{email} already exists')
    return render_template('Recipient.html')

# -------------------------
# OTP VERIFICATION
# -------------------------
@app.route('/otpverify/<udata>', methods=['GET', 'POST'])
def otpverify(udata):
    if request.method == 'POST':
        user_otp = request.form['otp']
        try:
            decrypted_userdata = dntoken(udata)
        except Exception as e:
            flash('Cannot process OTP. Please try registering again.')
            return redirect(url_for(f"{decrypted_userdata['role']}_register"))

        if decrypted_userdata['stored_otp'] == user_otp:
            cursor = mydb.cursor()
            table = f"{decrypted_userdata['role']}s"
            cursor.execute(f'INSERT INTO {table} (name,email,password) VALUES (%s,%s,%s)',
                           [decrypted_userdata['name'], decrypted_userdata['email'], decrypted_userdata['password']])
            mydb.commit()
            cursor.close()
            flash(f"{decrypted_userdata['role'].capitalize()} registered successfully!")
            return redirect(url_for(f"{decrypted_userdata['role']}_login"))
        else:
            flash('Invalid OTP. Please try again.')
            return redirect(url_for(f"{decrypted_userdata['role']}_register"))
    return render_template('otp.html')

# -------------------------
# LOGIN ROUTES
# -------------------------
@app.route('/admin_login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']

        cursor = mydb.cursor()
        cursor.execute('SELECT password FROM admins WHERE email=%s', [email])
        record = cursor.fetchone()

        if record and record[0] == password:
            session['user'] = email
            session['role'] = 'admin'
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid email or password.')
    return render_template('admin_login.html')


@app.route('/user_login', methods=['GET', 'POST'])
def recipient_login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']

        cursor = mydb.cursor()
        cursor.execute('SELECT password FROM recipients WHERE email=%s', [email])
        record = cursor.fetchone()

        if record and record[0] == password:
            session['user'] = email
            session['role'] = 'recipient'
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid email or password.')
    return render_template('user_login.html')

# -------------------------
# DASHBOARD & LOGOUT
# -------------------------
@app.route('/dashboard')
def dashboard():
    if session.get('user'):
        return render_template('dashboard.html', role=session.get('role'))
    else:
        flash('Please log in first.')
        return redirect(url_for('home'))

@app.route('/logout')
def logout():
    session.pop('user', None)
    session.pop('role', None)
    flash('Logged out successfully.')
    return redirect(url_for('home'))

# -------------------------
# RUN APP
# -------------------------
if __name__ == "__main__":
    app.run(debug=True)
