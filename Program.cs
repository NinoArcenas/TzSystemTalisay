using Microsoft.Data.SqlClient;
using System.Security.Cryptography;
using System.Text;
using System.Collections.Concurrent;
using Microsoft.AspNetCore.Http;
using System.IO;

var builder = WebApplication.CreateBuilder(args);

builder.Configuration.AddJsonFile("appsettings.json", optional: true, reloadOnChange: true);

var app = builder.Build();

var connectionString = builder.Configuration.GetConnectionString("DefaultConnection") ?? "Server=localhost;Database=LoginDemo;Trusted_Connection=True;TrustServerCertificate=True";
EnsureDatabaseAndTables(connectionString);

app.UseDefaultFiles();
app.UseStaticFiles();

app.MapPost("/api/register", async (UserDto dto) =>
{
    if (string.IsNullOrWhiteSpace(dto.Username) || string.IsNullOrWhiteSpace(dto.Password))
        return Results.BadRequest(new { message = "Username and password are required." });

    using var conn = new SqlConnection(connectionString);
    await conn.OpenAsync();

    using (var checkCmd = new SqlCommand("SELECT COUNT(*) FROM dbo.Users WHERE Username = @u", conn))
    {
        checkCmd.Parameters.AddWithValue("@u", dto.Username);
        var exists = (int)await checkCmd.ExecuteScalarAsync();
        if (exists > 0)
            return Results.BadRequest(new { message = "Username already exists." });
    }

    var salt = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
    var hash = HashPassword(dto.Password, salt);

    using (var insertCmd = new SqlCommand("INSERT INTO dbo.Users (Username, PasswordHash, PasswordSalt) VALUES (@u, @h, @s)", conn))
    {
        insertCmd.Parameters.AddWithValue("@u", dto.Username);
        insertCmd.Parameters.AddWithValue("@h", hash);
        insertCmd.Parameters.AddWithValue("@s", salt);
        await insertCmd.ExecuteNonQueryAsync();
    }

    return Results.Ok(new { message = "Registered successfully." });
});

app.MapPost("/api/login", async (UserDto dto) =>
{
    if (string.IsNullOrWhiteSpace(dto.Username) || string.IsNullOrWhiteSpace(dto.Password))
        return Results.BadRequest(new { message = "Username and password are required." });

    using var conn = new SqlConnection(connectionString);
    await conn.OpenAsync();

    string? salt = null;
    string? storedHash = null;
    using (var cmd = new SqlCommand("SELECT PasswordSalt, PasswordHash FROM dbo.Users WHERE Username = @u", conn))
    {
        cmd.Parameters.AddWithValue("@u", dto.Username);
        using var reader = await cmd.ExecuteReaderAsync();
        if (await reader.ReadAsync())
        {
            salt = reader.GetString(0);
            storedHash = reader.GetString(1);
        }
        else
        {
            return Results.BadRequest(new { message = "Invalid username or password." });
        }
    }

    var incomingHash = HashPassword(dto.Password, salt!);
    if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(incomingHash), Encoding.UTF8.GetBytes(storedHash!)))
        return Results.BadRequest(new { message = "Invalid username or password." });

    // Create simple session and set cookie
    var sessionId = Guid.NewGuid().ToString("N");
    SessionStore.Set(sessionId, dto.Username);
    return ResultsExtensions.WithCookie(Results.Ok(new { message = "Login successful." }), "sessionId", sessionId);
});

// Protected dashboard route
app.MapGet("/dashboard", (HttpRequest req) =>
{
    var sessionId = req.Cookies["sessionId"];
    if (string.IsNullOrEmpty(sessionId) || !SessionStore.Exists(sessionId))
        return Results.Redirect("/");

    var path = Path.Combine(app.Environment.WebRootPath, "dashboard.html");
    return Results.File(path, "text/html");
});

// Get current user from session
app.MapGet("/api/me", (HttpRequest req) =>
{
    var sessionId = req.Cookies["sessionId"];
    if (!string.IsNullOrEmpty(sessionId) && SessionStore.TryGet(sessionId, out var username))
        return Results.Ok(new { username });
    return Results.Unauthorized();
});

// Logout
app.MapPost("/api/logout", (HttpRequest req) =>
{
    var sessionId = req.Cookies["sessionId"];
    if (!string.IsNullOrEmpty(sessionId))
        SessionStore.Remove(sessionId);
    return ResultsExtensions.DeleteCookie(Results.Ok(new { message = "Logged out." }), "sessionId");
});

app.Run();

static void EnsureDatabaseAndTables(string connStr)
{
    var builder = new SqlConnectionStringBuilder(connStr);
    var dbName = string.IsNullOrWhiteSpace(builder.InitialCatalog) ? "LoginDemo" : builder.InitialCatalog;

    var masterBuilder = new SqlConnectionStringBuilder(connStr)
    {
        InitialCatalog = "master"
    };

    using (var masterConn = new SqlConnection(masterBuilder.ConnectionString))
    {
        masterConn.Open();
        var createDbSql = $"IF DB_ID(N'{dbName.Replace("'", "''")}') IS NULL CREATE DATABASE [{dbName}]";
        using var cmd = new SqlCommand(createDbSql, masterConn);
        cmd.ExecuteNonQuery();
    }

    using (var conn = new SqlConnection(connStr))
    {
        conn.Open();
        var createTableSql = @"
IF OBJECT_ID(N'dbo.Users', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.Users (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        Username NVARCHAR(50) NOT NULL UNIQUE,
        PasswordHash NVARCHAR(128) NOT NULL,
        PasswordSalt NVARCHAR(64) NOT NULL,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
    );
END";
        using var cmd = new SqlCommand(createTableSql, conn);
        cmd.ExecuteNonQuery();
    }
}

static string HashPassword(string password, string salt)
{
    using var sha = SHA256.Create();
    var bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(salt + password));
    return Convert.ToHexString(bytes);
}

record UserDto(string Username, string Password);

// Simple in-memory session store
static class SessionStore
{
    private static readonly ConcurrentDictionary<string, string> Store = new();
    public static void Set(string id, string username) => Store[id] = username;
    public static bool Exists(string id) => Store.ContainsKey(id);
    public static bool TryGet(string id, out string username) => Store.TryGetValue(id, out username!);
    public static bool Remove(string id) => Store.TryRemove(id, out _);
}

// Helpers to attach cookies to minimal Results
static class ResultsExtensions
{
    public static IResult WithCookie(IResult result, string name, string value)
        => new CookieResultWrapper(result, name, value, delete: false);
    public static IResult DeleteCookie(IResult result, string name)
        => new CookieResultWrapper(result, name, value: "", delete: true);

    private sealed class CookieResultWrapper : IResult
    {
        private readonly IResult _inner;
        private readonly string _name;
        private readonly string _value;
        private readonly bool _delete;
        public CookieResultWrapper(IResult inner, string name, string value, bool delete)
        { _inner = inner; _name = name; _value = value; _delete = delete; }
        public async Task ExecuteAsync(HttpContext httpContext)
        {
            if (_delete)
            {
                httpContext.Response.Cookies.Delete(_name);
            }
            else
            {
                httpContext.Response.Cookies.Append(_name, _value, new CookieOptions
                {
                    HttpOnly = true,
                    SameSite = SameSiteMode.Lax,
                    Secure = false,
                    Expires = DateTimeOffset.UtcNow.AddHours(2)
                });
            }
            await _inner.ExecuteAsync(httpContext);
        }
    }
}
