"""Local integration test: no network requests and no full training."""
from app import app

def main():
    app.config['TESTING'] = True
    with app.test_client() as client:
        for path in ('/', '/login', '/static/style.css'):
            assert client.get(path).status_code == 200, path
        with client.session_transaction() as session:
            session['logged_in'] = True
        for path in ('/upload', '/scanner', '/performance', '/graphs', '/history', '/api/history'):
            assert client.get(path).status_code == 200, path
    print('Flask page and CSS smoke tests passed.')

if __name__ == '__main__':
    main()
