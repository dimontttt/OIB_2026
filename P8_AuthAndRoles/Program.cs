using System;
using System.Collections.Generic;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace AuthLab
{
    public class User
    {
        public string Login { get; set; } = string.Empty;
        public string PasswordHash { get; set; } = string.Empty;
        public string Salt { get; set; } = string.Empty;
        public string[] Roles { get; set; } = Array.Empty<string>();
    }

    public static class Protector
    {
        private static Dictionary<string, User> _users = new Dictionary<string, User>();

        public static User Register(string userName, string password, string[]? roles = null)
        {
            if (_users.ContainsKey(userName))
                throw new Exception($"Користувач {userName} вже зареєстрований.");

            byte[] saltBytes = RandomNumberGenerator.GetBytes(16);
            string saltText = Convert.ToBase64String(saltBytes);

            string saltedHashedPassword = SaltAndHashPassword(password, saltText);

            var user = new User
            {
                Login = userName,
                PasswordHash = saltedHashedPassword,
                Salt = saltText,
                Roles = roles ?? Array.Empty<string>()
            };

            _users.Add(user.Login, user);
            return user;
        }

        public static bool CheckPassword(string userName, string password)
        {
            if (!_users.ContainsKey(userName))
                return false;

            User user = _users[userName];
            string saltedHashedPassword = SaltAndHashPassword(password, user.Salt);

            return saltedHashedPassword == user.PasswordHash;
        }

        public static void LogIn(string userName, string password)
        {
            if (CheckPassword(userName, password))
            {
                var identity = new GenericIdentity(userName, "OIBAuth");
                var principal = new GenericPrincipal(identity, _users[userName].Roles);
                Thread.CurrentPrincipal = principal;
            }
            else
            {
                Thread.CurrentPrincipal = null;
            }
        }

        private static string SaltAndHashPassword(string password, string salt)
        {
            byte[] saltBytes = Convert.FromBase64String(salt);
            byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(
                password,
                saltBytes,
                10000,
                HashAlgorithmName.SHA256,
                32
            );
            return Convert.ToBase64String(hashBytes);
        }
    }

    internal class Program
    {
        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            Protector.Register("admin_ivan", "Pass123!", new[] { "Admins", "Users" });
            Protector.Register("moder_olena", "Pass456!", new[] { "Moderators", "Users" });
            Protector.Register("user_petro", "Pass789!", new[] { "Users" });
            Protector.Register("guest_anna", "Pass000!", null);

            TestUserAccess("admin_ivan", "Pass123!");
            TestUserAccess("moder_olena", "Pass456!");
            TestUserAccess("user_petro", "Pass789!");
            TestUserAccess("guest_anna", "WrongPass");
        }

        static void TestUserAccess(string login, string password)
        {
            Console.WriteLine($"--- Спроба входу: {login} ---");
            Protector.LogIn(login, password);

            if (Thread.CurrentPrincipal?.Identity == null || !Thread.CurrentPrincipal.Identity.IsAuthenticated)
            {
                Console.WriteLine("Помилка автентифікації: невірний логін або пароль.\n");
                return;
            }

            Console.WriteLine($"Успішний вхід як {Thread.CurrentPrincipal.Identity.Name}.");
            try
            {
                OnlyForAdminsFeature();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Відмова в доступі ({ex.GetType().Name}): {ex.Message}");
            }
            Console.WriteLine();
        }

        public static void OnlyForAdminsFeature()
        {
            if (Thread.CurrentPrincipal == null)
            {
                throw new SecurityException("Thread.CurrentPrincipal cannot be null.");
            }

            if (!Thread.CurrentPrincipal.IsInRole("Admins"))
            {
                throw new SecurityException("User must be a member of Admins to access this feature.");
            }

            Console.WriteLine("Доступ дозволено: виконано функцію для адміністраторів!");
        }
    }
}