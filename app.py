from flask import Flask
from reverse_shell import bp as reverse_shell_bp

app = Flask(__name__)
app.register_blueprint(reverse_shell_bp)

@app.route('/')
def hello_world():
    return 'Hello, World!'
