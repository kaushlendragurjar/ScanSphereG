"""
Authentication routes for ScanSphareG
Implements secure login, signup, and logout with CSRF protection
"""
from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_user, logout_user, login_required, current_user
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, BooleanField
from wtforms.validators import DataRequired, Email, Length, EqualTo, ValidationError
from email_validator import validate_email, EmailNotValidError

from models.user_model import User
from utils.security import log_activity, sanitize_input

auth_bp = Blueprint('auth', __name__)


class LoginForm(FlaskForm):
    """Login form with CSRF protection"""
    username = StringField('Username', validators=[
        DataRequired(message="Username is required"),
        Length(min=3, max=50, message="Username must be between 3 and 50 characters")
    ])
    password = PasswordField('Password', validators=[
        DataRequired(message="Password is required")
    ])
    remember_me = BooleanField('Remember Me')


class SignupForm(FlaskForm):
    """Registration form with validation"""
    username = StringField('Username', validators=[
        DataRequired(message="Username is required"),
        Length(min=3, max=50, message="Username must be between 3 and 50 characters")
    ])
    email = StringField('Email', validators=[
        DataRequired(message="Email is required"),
        Email(message="Please enter a valid email address")
    ])
    password = PasswordField('Password', validators=[
        DataRequired(message="Password is required"),
        Length(min=8, message="Password must be at least 8 characters")
    ])
    confirm_password = PasswordField('Confirm Password', validators=[
        DataRequired(message="Please confirm your password"),
        EqualTo('password', message="Passwords do not match")
    ])

    def validate_username(self, field):
        """Custom username validation"""
        is_valid, message = User.validate_username(field.data)
        if not is_valid:
            raise ValidationError(message)
        if User.username_exists(field.data):
            raise ValidationError("Username is already taken")

    def validate_email(self, field):
        """Custom email validation"""
        try:
            valid = validate_email(field.data)
            field.data = valid.email
        except EmailNotValidError as e:
            raise ValidationError(str(e))

        if User.email_exists(field.data):
            raise ValidationError("Email is already registered")

    def validate_password(self, field):
        """Custom password strength validation"""
        is_valid, message = User.validate_password_strength(field.data)
        if not is_valid:
            raise ValidationError(message)


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    """Handle user login with rate limiting and lockout"""
    if current_user.is_authenticated:
        return redirect(url_for('scan.dashboard'))

    form = LoginForm()

    if form.validate_on_submit():
        username = sanitize_input(form.username.data)
        password = form.password.data

        user = User.get_by_username(username)

        if user is None:
            flash('Invalid username or password', 'danger')
            log_activity(None, 'login_failed', f'Unknown username: {username}', request)
            return render_template('login.html', form=form)

        if user.is_locked():
            remaining = user.get_remaining_lockout_time()
            minutes = remaining // 60
            flash(f'Account is locked. Try again in {minutes} minutes.', 'danger')
            log_activity(user.id, 'login_locked', 'Login attempt on locked account', request)
            return render_template('login.html', form=form)

        if not user.check_password(password):
            user.increment_failed_attempts()
            remaining_attempts = user.get_remaining_attempts()

            if remaining_attempts == 0:
                flash('Account has been locked due to too many failed attempts.', 'danger')
            else:
                flash(f'Invalid password. {remaining_attempts} attempts remaining.', 'danger')

            log_activity(user.id, 'login_failed', 'Invalid password', request)
            return render_template('login.html', form=form)

        user.reset_failed_attempts()
        login_user(user, remember=form.remember_me.data)
        log_activity(user.id, 'login_success', 'User logged in', request)

        flash('Welcome back!', 'success')

        next_page = request.args.get('next')
        if next_page and next_page.startswith('/'):
            return redirect(next_page)
        return redirect(url_for('scan.dashboard'))

    return render_template('login.html', form=form)


@auth_bp.route('/signup', methods=['GET', 'POST'])
def signup():
    """Handle user registration"""
    if current_user.is_authenticated:
        return redirect(url_for('scan.dashboard'))

    form = SignupForm()

    if form.validate_on_submit():
        username = sanitize_input(form.username.data)
        email = form.email.data.lower()
        password = form.password.data

        user = User.create(username, email, password)

        if user:
            log_activity(user.id, 'signup', 'New user registered', request)
            flash('Account created successfully! Please log in.', 'success')
            return redirect(url_for('auth.login'))
        else:
            flash('An error occurred. Please try again.', 'danger')

    return render_template('signup.html', form=form)


@auth_bp.route('/logout')
@login_required
def logout():
    """Handle user logout"""
    log_activity(current_user.id, 'logout', 'User logged out', request)
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('scan.index'))
