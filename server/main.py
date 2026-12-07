import http.server
import socketserver
# đây chỉ là test tạo máy chủ http của tôi thôi
PORT = 8080
Handler = http.server.SimpleHTTPRequestHandler

with socketserver.TCPServer(("", PORT), Handler) as httpd:
    print("serving at port", PORT)
    httpd.serve_forever()