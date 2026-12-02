using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using SecureRnd;

namespace P5_AES
{
    internal class Program
    {
        // Метод для симетричного шифрування (DES, TripleDES)
        static byte[] EncryptSymmetric(SymmetricAlgorithm algorithm, byte[] data, byte[] key, byte[] iv)
        {
            algorithm.Key = key;
            algorithm.IV = iv;

            using (MemoryStream ms = new MemoryStream())
            {
                using (CryptoStream cs = new CryptoStream(ms, algorithm.CreateEncryptor(), CryptoStreamMode.Write))
                {
                    cs.Write(data, 0, data.Length);
                    cs.FlushFinalBlock();
                    return ms.ToArray();
                }
            }
        }

        // Метод для розшифровування (DES, TripleDES)
        static byte[] DecryptSymmetric(SymmetricAlgorithm algorithm, byte[] data, byte[] key, byte[] iv)
        {
            algorithm.Key = key;
            algorithm.IV = iv;

            using (MemoryStream ms = new MemoryStream(data))
            {
                using (CryptoStream cs = new CryptoStream(ms, algorithm.CreateDecryptor(), CryptoStreamMode.Read))
                {
                    using (MemoryStream msPlain = new MemoryStream())
                    {
                        cs.CopyTo(msPlain);
                        return msPlain.ToArray();
                    }
                }
            }
        }

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            Console.WriteLine("=== Лабораторна робота №5. Симетричне шифрування ===");
            Console.WriteLine();

            string originalText = "Секретне повідомлення для лабораторної роботи";
            byte[] plainBytes = Encoding.UTF8.GetBytes(originalText);

            Console.WriteLine($"Оригінальний текст: {originalText}");
            Console.WriteLine("--------------------------------------------------");

            // ==========================================
            // ЗАВДАННЯ 1: AES, DES, TripleDES з випадковими ключами
            // ==========================================
            Console.WriteLine("[ЗАВДАННЯ 1: Випадкова генерація ключів та IV]");

            // 1. AES (через окремий клас AesCipher за зразком методички)
            var aesCipher = new AesCipher();
            byte[] aesKey = SecureRandomGenerator.GenerateRndBytes(32); // 256 біт
            byte[] aesIv = SecureRandomGenerator.GenerateRndBytes(16);  // 128 біт

            byte[] aesEncrypted = aesCipher.Encrypt(plainBytes, aesKey, aesIv);
            byte[] aesDecrypted = aesCipher.Decrypt(aesEncrypted, aesKey, aesIv);

            Console.WriteLine($"\n[AES-256]:");
            Console.WriteLine($"  Ключ (Base64): {Convert.ToBase64String(aesKey)}");
            Console.WriteLine($"  IV (Base64):   {Convert.ToBase64String(aesIv)}");
            Console.WriteLine($"  Шифротекст:    {Convert.ToBase64String(aesEncrypted)}");
            Console.WriteLine($"  Розшифровано:  {Encoding.UTF8.GetString(aesDecrypted)}");

            // 2. DES (розмір блоку 8 байтів, ключ 8 байтів)
            using (var des = DES.Create())
            {
                byte[] desKey = SecureRandomGenerator.GenerateRndBytes(8);
                byte[] desIv = SecureRandomGenerator.GenerateRndBytes(8);

                byte[] desEnc = EncryptSymmetric(des, plainBytes, desKey, desIv);
                byte[] desDec = DecryptSymmetric(des, desEnc, desKey, desIv);

                Console.WriteLine($"\n[DES]:");
                Console.WriteLine($"  Шифротекст:    {Convert.ToBase64String(desEnc)}");
                Console.WriteLine($"  Розшифровано:  {Encoding.UTF8.GetString(desDec)}");
            }

            // 3. TripleDES (розмір ключа 24 байти, IV 8 байтів)
            using (var tdes = TripleDES.Create())
            {
                byte[] tdesKey = SecureRandomGenerator.GenerateRndBytes(24);
                byte[] tdesIv = SecureRandomGenerator.GenerateRndBytes(8);

                byte[] tdesEnc = EncryptSymmetric(tdes, plainBytes, tdesKey, tdesIv);
                byte[] tdesDec = DecryptSymmetric(tdes, tdesEnc, tdesKey, tdesIv);

                Console.WriteLine($"\n[TripleDES]:");
                Console.WriteLine($"  Шифротекст:    {Convert.ToBase64String(tdesEnc)}");
                Console.WriteLine($"  Розшифровано:  {Encoding.UTF8.GetString(tdesDec)}");
            }

            Console.WriteLine("\n--------------------------------------------------");

            // ==========================================
            // ЗАВДАННЯ 2: Генерація ключа з пароля (PBKDF2)
            // ==========================================
            Console.WriteLine("[ЗАВДАННЯ 2: Генерація ключа і IV з пароля через PBKDF2]");

            string userPassword = "MyPassword";
            int variantNumber = 1;
            int iterations = variantNumber * 10000;

            // Генеруємо випадкову сіль довжиною 32 байти
            byte[] salt = SecureRandomGenerator.GenerateRndBytes(32);

            Console.WriteLine($"Пароль: {userPassword}");
            Console.WriteLine($"Кількість ітерацій: {iterations}");
            Console.WriteLine($"Сіль (Base64): {Convert.ToBase64String(salt)}");

            // Генерація 32 байтів для ключа і 16 байтів для IV через PBKDF2
            byte[] derivedKey = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(userPassword),
                salt,
                iterations,
                HashAlgorithmName.SHA256,
                32);

            byte[] derivedIv = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(userPassword + "_iv"),
                salt,
                iterations,
                HashAlgorithmName.SHA256,
                16);

            // Шифрування та розшифрування згенерованими ключами
            byte[] pbkdfEncrypted = aesCipher.Encrypt(plainBytes, derivedKey, derivedIv);
            byte[] pbkdfDecrypted = aesCipher.Decrypt(pbkdfEncrypted, derivedKey, derivedIv);

            Console.WriteLine($"\nОтриманий ключ (Base64): {Convert.ToBase64String(derivedKey)}");
            Console.WriteLine($"Отриманий IV (Base64):   {Convert.ToBase64String(derivedIv)}");
            Console.WriteLine($"Шифротекст (AES):        {Convert.ToBase64String(pbkdfEncrypted)}");
            Console.WriteLine($"Розшифровано успішно:    {Encoding.UTF8.GetString(pbkdfDecrypted)}");

            Console.WriteLine("\nНатисніть будь-яку клавішу для виходу...");
            Console.ReadKey();
        }
    }
}