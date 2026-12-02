using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace P4_PasswordHashing
{
    public class UserRecord
    {
        public string Login { get; set; } = string.Empty;
        public string Salt { get; set; } = string.Empty;
        public string PasswordHash { get; set; } = string.Empty;
    }

    internal class Program
    {
        private static Dictionary<string, UserRecord> _usersDatabase = new Dictionary<string, UserRecord>();

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            // Номер варіанта за списком
            int variantNumber = 1;

            Console.WriteLine("=== Лабораторна робота: Безпечне зберігання паролів ===");
            Console.WriteLine($"Варіант: {variantNumber}\n");

            // ДЕМОНСТРАЦІЯ ЗАВДАННЯ 1: Хешування з сіллю (SaltedHash)
            Console.WriteLine("--- 1. Завдання 1: Демонстрація класу SaltedHash ---");
            string rawPassword = "StudentPassword2026";
            byte[] pwdBytes = Encoding.UTF8.GetBytes(rawPassword);
            byte[] salt = SaltedHash.GenerateSalt(32);
            byte[] saltedHash = SaltedHash.HashPasswordWithSalt(pwdBytes, salt);

            Console.WriteLine($"Вхідний пароль: {rawPassword}");
            Console.WriteLine($"Згенерована сіль (Base64): {Convert.ToBase64String(salt)}");
            Console.WriteLine($"Отриманий хеш (Base64):     {Convert.ToBase64String(saltedHash)}\n");

            // ДЕМОНСТРАЦІЯ ЗАВДАННЯ 2: Вимірювання часу для 10 значень
            Console.WriteLine("--- 2. Завдання 2: Залежність часу від числа ітерацій ---");
            int startIterations = variantNumber * 10000;
            int step = 50000;
            byte[] benchSalt = PBKDF2.GenerateSalt(32);

            Console.WriteLine("{0,-6} | {1,-15} | {2,-15}", "№", "К-сть ітерацій", "Час (мс)");
            Console.WriteLine(new string('-', 42));

            for (int i = 0; i < 10; i++)
            {
                int currentIterations = startIterations + (i * step);

                Stopwatch sw = Stopwatch.StartNew();
                PBKDF2.HashPassword("BenchmarkPass", benchSalt, currentIterations, HashAlgorithmName.SHA256, 32);
                sw.Stop();

                Console.WriteLine("{0,-6} | {1,-15} | {2,-15}", (i + 1), currentIterations, sw.ElapsedMilliseconds);
            }
            Console.WriteLine();

            // ДЕМОНСТРАЦІЯ ЗАВДАННЯ 3: Реєстрація та Автентифікація
            Console.WriteLine("--- 3. Завдання 3: Реєстрація та автентифікація ---");
            int userIterations = variantNumber * 10000;
            if (userIterations < 10000) userIterations = 10000;

            // Реєстрація
            Register("admin_user", "SecurePass123!", userIterations);

            // Перевірка 1: Вхід з коректними даними
            Console.WriteLine("\nСпроба входу з правильним паролем:");
            Login("admin_user", "SecurePass123!", userIterations);

            // Перевірка 2: Вхід з неправильним паролем
            Console.WriteLine("\nСпроба входу з неправильним паролем:");
            Login("admin_user", "WrongPassword", userIterations);

            Console.WriteLine("\nНатисніть Enter для виходу...");
            Console.ReadLine();
        }

        static void Register(string login, string password, int iterations)
        {
            if (_usersDatabase.ContainsKey(login))
            {
                Console.WriteLine("Користувач вже існує.");
                return;
            }

            byte[] salt = PBKDF2.GenerateSalt(32);
            byte[] hash = PBKDF2.HashPassword(password, salt, iterations, HashAlgorithmName.SHA256, 32);

            _usersDatabase[login] = new UserRecord
            {
                Login = login,
                Salt = Convert.ToBase64String(salt),
                PasswordHash = Convert.ToBase64String(hash)
            };

            Console.WriteLine($"Користувача '{login}' зареєстровано.");
            Console.WriteLine($"Сіль у БД: {_usersDatabase[login].Salt.Substring(0, 16)}...");
            Console.WriteLine($"Хеш у БД:  {_usersDatabase[login].PasswordHash.Substring(0, 16)}...");
        }

        static bool Login(string login, string inputPassword, int iterations)
        {
            if (!_usersDatabase.ContainsKey(login))
            {
                Console.WriteLine("Користувача не знайдено!");
                return false;
            }

            var record = _usersDatabase[login];
            byte[] saltBytes = Convert.FromBase64String(record.Salt);
            byte[] inputHash = PBKDF2.HashPassword(inputPassword, saltBytes, iterations, HashAlgorithmName.SHA256, 32);

            string inputHashStr = Convert.ToBase64String(inputHash);

            if (inputHashStr == record.PasswordHash)
            {
                Console.WriteLine("[АВТОРИЗОВАНО]: Пароль збігається. Вхід дозволено.");
                return true;
            }
            else
            {
                Console.WriteLine("[ВІДХИЛЕНО]: Невірний пароль!");
                return false;
            }
        }
    }
}
/*
 * ЗАВДАННЯ 2: Основні способи зберігання паролів 
 * 
 * 1. Шифрування паролів:
 *    - Переваги: дозволяє розшифрувати та відновити оригінальний пароль користувача.
 *    - Недоліки: складно безпечно зберігати та передавати секретні ключі; при викраденні ключа 
 *      й бази зловмисник розшифрує всі паролі.
 *    - Висновок: недоцільно для звичайного входу; використовується лише там, де системі 
 *      критично потрібно знати чистий пароль.
 * 
 * 2. Звичайне хешування (SHA-256):
 *    - Переваги: односторонність (пароль не можна відновити назад) та висока швидкість обчислення.
 *    - Недоліки: однакові паролі дають однаковий хеш; легко ламається словниковими атаками, 
 *      райдужними таблицями та швидким перебором на відеокартах.
 *    - Висновок: недостатньо надійно без додаткового захисту; підходить лише для старих систем 
 *      або перевірки цілісності даних.
 * 
 * 3. Хешування з додаванням «солі» (SaltedHash + SHA-256):
 *    - Переваги: випадкова 32-байтна сіль робить хеші однакових паролів різними та повністю 
 *      захищає від атак за допомогою райдужних таблиць.
 *    - Недоліки: не рятує від прямого перебору (brute-force) на потужному обладнанні, оскільки 
 *      сама хеш-функція залишається швидкою, а сіль не є секретною.
 *    - Висновок: обов'язковий базовий крок захисту, але потребує додаткового сповільнення обчислень.
 * 
 * 4. Стандарт PBKDF2 (Rfc2898DeriveBytes + SHA-256):
 *    - Переваги: поєднує криптостійку сіль і багато тисяч ітерацій, що штучно сповільнює 
 *      обчислення і робить прямий перебір пароля надто довгим.
 *    - Недоліки: збільшує навантаження на процесор сервера при автентифікації, тому потребує 
 *      правильного підбору кількості ітерацій.
 *    - Висновок: найбільш рекомендований і надійний спосіб для безпечного зберігання паролів.
 */