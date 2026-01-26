import requests

url = 'http://localhost:5000/analyze'
files = {'file': open('test_xss.html', 'rb')}
try:
    r = requests.post(url, files=files)
    print(r.text)
except Exception as e:
    print(e)
