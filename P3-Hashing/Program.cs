using System;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace P3_Hashing
{
    internal class Program
    {
        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            // Завдання 1: Дослідження хеш-функцій та лавинного ефекту
            const string strForHash1 = "Hello World!";
            const string strForHash2 = "Hello World!";
            const string strForHash3 = "Hello world!";

            var md5ForStr1 = ComputeHashMd5(Encoding.UTF8.GetBytes(strForHash1));
            var md5ForStr2 = ComputeHashMd5(Encoding.UTF8.GetBytes(strForHash2));
            var md5ForStr3 = ComputeHashMd5(Encoding.UTF8.GetBytes(strForHash3));

            Guid guid1 = new Guid(md5ForStr1);
            Guid guid2 = new Guid(md5ForStr2);
            Guid guid3 = new Guid(md5ForStr3);

            Console.WriteLine($"Str: {strForHash1}");
            Console.WriteLine($"Hash MD5: {Convert.ToBase64String(md5ForStr1)}");
            Console.WriteLine($"GUID: {guid1}");

            Console.WriteLine($"Str: {strForHash2}");
            Console.WriteLine($"Hash MD5: {Convert.ToBase64String(md5ForStr2)}");
            Console.WriteLine($"GUID: {guid2}");
            Console.WriteLine($"(GUID1 == GUID2) = {guid1 == guid2}");

            Console.WriteLine($"Str: {strForHash3}");
            Console.WriteLine($"Hash MD5: {Convert.ToBase64String(md5ForStr3)}");
            Console.WriteLine($"GUID: {guid3}");

            // Демонстрація інших алгоритмів (SHA)
            var sha256ForStr1 = ComputeHashSha256(Encoding.UTF8.GetBytes(strForHash1));
            Console.WriteLine($"SHA256: {Convert.ToBase64String(sha256ForStr1)}");

            var sha1ForStr1 = ComputeHashSha1(Encoding.UTF8.GetBytes(strForHash1));
            Console.WriteLine($"SHA1: {Convert.ToBase64String(sha1ForStr1)}");

            var sha512ForStr1 = ComputeHashSha512(Encoding.UTF8.GetBytes(strForHash1));
            Console.WriteLine($"SHA512: {Convert.ToBase64String(sha512ForStr1)}");

            Console.WriteLine();

            // Завдання 2: Відновлення пароля за MD5 хеш-кодом
            Guid targetGuid = new Guid("{41664ae3-8eeb-be01-f730-cdb5e6f6ce4e}");
            byte[] targetBytes = targetGuid.ToByteArray();

            Console.WriteLine($"Пошук пароля для хешу: {targetGuid}");
            var sw = Stopwatch.StartNew();
            string? recoveredPassword = null;

            Parallel.For(0, 100_000_000, (i, loopState) =>
            {
                string candidate = i.ToString("D8");
                byte[] candidateBytes = Encoding.UTF8.GetBytes(candidate);
                byte[] hash = ComputeHashMd5(candidateBytes);

                if (hash.AsSpan().SequenceEqual(targetBytes))
                {
                    recoveredPassword = candidate;
                    loopState.Stop();
                }
            });

            sw.Stop();
            Console.WriteLine($"Відновлений пароль: {recoveredPassword}");
            Console.WriteLine($"Час виконання: {sw.ElapsedMilliseconds} мс\n");

            // Завдання 3: Автентифіковане хешування HMAC
            // Генерація секретного ключа за допомогою RandomNumberGenerator
            byte[] key = new byte[32];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(key);
            }

            byte[] toBeHashed = Encoding.UTF8.GetBytes("Hello World!");

            var md5Hmac = ComputeHmacMd5(toBeHashed, key);
            var sha1Hmac = ComputeHmacsha1(toBeHashed, key);
            var sha256Hmac = ComputeHmacsha256(toBeHashed, key);
            var sha512Hmac = ComputeHmacsha512(toBeHashed, key);

            Console.WriteLine("MD5 HMAC");
            Console.WriteLine($"hash = {Convert.ToBase64String(md5Hmac)}");

            Console.WriteLine("SHA 1 HMAC");
            Console.WriteLine($"hash = {Convert.ToBase64String(sha1Hmac)}");

            Console.WriteLine("SHA 256 HMAC");
            Console.WriteLine($"hash = {Convert.ToBase64String(sha256Hmac)}");

            Console.WriteLine("SHA 512 HMAC");
            Console.WriteLine($"hash = {Convert.ToBase64String(sha512Hmac)}");

            // Перевірка автентичності повідомлення
            bool isAuthentic = VerifyHmac(toBeHashed, sha256Hmac, key);
            Console.WriteLine($"\nПеревірка автентичності оригінального повідомлення: {isAuthentic}");

            byte[] tamperedData = Encoding.UTF8.GetBytes("Hello world!");
            bool isTamperedAuthentic = VerifyHmac(tamperedData, sha256Hmac, key);
            Console.WriteLine($"Перевірка автентичності зміненого повідомлення: {isTamperedAuthentic}");

            Console.ReadKey();
        }

        // Методи хешування
        static byte[] ComputeHashMd5(byte[] dataForHash)
        {
            using (var md5 = MD5.Create())
            {
                return md5.ComputeHash(dataForHash);
            }
        }

        public static byte[] ComputeHashSha256(byte[] toBeHashed)
        {
            using (var sha256 = SHA256.Create())
            {
                return sha256.ComputeHash(toBeHashed);
            }
        }

        public static byte[] ComputeHashSha1(byte[] toBeHashed)
        {
            using (var sha1 = SHA1.Create())
            {
                return sha1.ComputeHash(toBeHashed);
            }
        }

        public static byte[] ComputeHashSha512(byte[] toBeHashed)
        {
            using (var sha512 = SHA512.Create())
            {
                return sha512.ComputeHash(toBeHashed);
            }
        }

        // Методи HMAC
        public static byte[] ComputeHmacMd5(byte[] toBeHashed, byte[] key)
        {
            using (var hmac = new HMACMD5(key))
            {
                return hmac.ComputeHash(toBeHashed);
            }
        }

        public static byte[] ComputeHmacsha1(byte[] toBeHashed, byte[] key)
        {
            using (var hmac = new HMACSHA1(key))
            {
                return hmac.ComputeHash(toBeHashed);
            }
        }

        public static byte[] ComputeHmacsha256(byte[] toBeHashed, byte[] key)
        {
            using (var hmac = new HMACSHA256(key))
            {
                return hmac.ComputeHash(toBeHashed);
            }
        }

        public static byte[] ComputeHmacsha512(byte[] toBeHashed, byte[] key)
        {
            using (var hmac = new HMACSHA512(key))
            {
                return hmac.ComputeHash(toBeHashed);
            }
        }

        // Метод перевірки автентичності
        public static bool VerifyHmac(byte[] data, byte[] receivedHmac, byte[] key)
        {
            byte[] computedHmac = ComputeHmacsha256(data, key);
            return CryptographicOperations.FixedTimeEquals(computedHmac, receivedHmac);
        }
    }
}