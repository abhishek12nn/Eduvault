from main import app

print("✅ Flask app initialized successfully")
print(f"Email Username: {app.config['MAIL_USERNAME']}")
print(f"Email Server: {app.config['MAIL_SERVER']}")
print("App is ready to send emails!")
