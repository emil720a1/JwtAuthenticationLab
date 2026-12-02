package ua.edu.lab;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.Map;

/** Локальна демонстрація: користувач і пароль наведені лише для навчання. */
public final class App {
    private static final int MAX_BODY_BYTES = 4096;
    private static final String DEMO_USER = "student";
    private static final String DEMO_PASSWORD = "DemoPass123";
    private final TokenService tokens = new TokenService(Jwts.SIG.HS256.key().build());

    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 8081), 0);
        App app = new App();
        server.createContext("/", app::handle);
        server.start();
        System.out.println("Відкрийте http://127.0.0.1:8081/ ; зупинка: Ctrl+C");
    }

    private void handle(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if ("/".equals(path) && "GET".equals(method)) {
                resource(exchange, "/index.html", "text/html; charset=UTF-8");
            } else if ("/app.js".equals(path) && "GET".equals(method)) {
                resource(exchange, "/app.js", "text/javascript; charset=UTF-8");
            } else if ("/style.css".equals(path) && "GET".equals(method)) {
                resource(exchange, "/style.css", "text/css; charset=UTF-8");
            } else if ("/login".equals(path) && "POST".equals(method)) {
                login(exchange);
            } else if ("/protected".equals(path) && "GET".equals(method)) {
                protectedResource(exchange);
            } else {
                respond(exchange, 404, "text/plain; charset=UTF-8", "Ресурс не знайдено");
            }
        } finally {
            exchange.close();
        }
    }

    private void login(HttpExchange exchange) throws IOException {
        String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
        if (contentType == null || !contentType.toLowerCase(java.util.Locale.ROOT)
                .startsWith("application/x-www-form-urlencoded")) {
            respond(exchange, 415, "text/plain; charset=UTF-8", "Непідтримуваний формат");
            return;
        }
        byte[] body = exchange.getRequestBody().readNBytes(MAX_BODY_BYTES + 1);
        if (body.length > MAX_BODY_BYTES) {
            respond(exchange, 413, "text/plain; charset=UTF-8", "Запит завеликий");
            return;
        }
        Map<String, String> fields = new HashMap<>();
        try {
            for (String pair : new String(body, StandardCharsets.UTF_8).split("&")) {
                String[] parts = pair.split("=", 2);
                String name = URLDecoder.decode(parts[0], StandardCharsets.UTF_8);
                String value = URLDecoder.decode(parts.length > 1 ? parts[1] : "", StandardCharsets.UTF_8);
                if (fields.putIfAbsent(name, value) != null) {
                    respond(exchange, 400, "text/plain; charset=UTF-8", "Повторне поле");
                    return;
                }
            }
        } catch (IllegalArgumentException ex) {
            respond(exchange, 400, "text/plain; charset=UTF-8", "Некоректний запит");
            return;
        }
        String username = fields.getOrDefault("username", "");
        String password = fields.getOrDefault("password", "");
        if (!constantTimeEquals(DEMO_USER, username) || !constantTimeEquals(DEMO_PASSWORD, password)) {
            respond(exchange, 401, "text/plain; charset=UTF-8", "Неправильний логін або пароль");
            return;
        }
        respond(exchange, 200, "text/plain; charset=UTF-8", tokens.issue(DEMO_USER));
    }

    private void protectedResource(HttpExchange exchange) throws IOException {
        String authorization = exchange.getRequestHeaders().getFirst("Authorization");
        if (authorization == null || !authorization.startsWith("Bearer ")) {
            respond(exchange, 401, "text/plain; charset=UTF-8", "Потрібен Bearer-токен");
            return;
        }
        try {
            String username = tokens.verify(authorization.substring(7)).getSubject();
            if (!DEMO_USER.equals(username)) {
                throw new IllegalArgumentException("Невідомий користувач");
            }
            respond(exchange, 200, "text/plain; charset=UTF-8", "Доступ дозволено для користувача " + DEMO_USER);
        } catch (JwtException | IllegalArgumentException ex) {
            respond(exchange, 401, "text/plain; charset=UTF-8", "Токен недійсний або прострочений");
        }
    }

    private static boolean constantTimeEquals(String expected, String actual) {
        return MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),
                actual.getBytes(StandardCharsets.UTF_8));
    }

    private static void resource(HttpExchange exchange, String name, String type) throws IOException {
        try (InputStream stream = App.class.getResourceAsStream(name)) {
            if (stream == null) {
                respond(exchange, 500, "text/plain; charset=UTF-8", "Відсутній ресурс");
                return;
            }
            respond(exchange, 200, type, new String(stream.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    private static void respond(HttpExchange exchange, int status, String contentType, String body)
            throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
    }
}
