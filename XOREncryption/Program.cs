using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace P4_XOREncryption
{
    internal class Program
    {
        static byte[] GenerateKey(int length)
        {
            byte[] key = new byte[length];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(key);
            }
            return key;
        }

        static byte[] VernamCipher(byte[] data, byte[] key)
        {
            byte[] result = new byte[data.Length];

            for (int i = 0; i < data.Length; i++)
            {
                result[i] = (byte)(data[i] ^ key[i % key.Length]);
            }

            return result;
        }

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.WriteLine("=== Лабораторна робота: Шифр Вернама ===");

            // --- ЗАВДАННЯ 1 і 2 ---
            string originalFileName = "test_message.txt";
            string encryptedFileName = "test_message.dat";
            string decryptedFileName = "test_decrypted.txt";

            string messageText = "Мережеві та інтернет технології. Бачинський Дмитро";
            File.WriteAllText(originalFileName, messageText, Encoding.UTF8);

            byte[] originalData = File.ReadAllBytes(originalFileName);
            byte[] key = GenerateKey(originalData.Length);
            File.WriteAllBytes("secret.key", key);

            byte[] encryptedData = VernamCipher(originalData, key);
            File.WriteAllBytes(encryptedFileName, encryptedData);
            Console.WriteLine($"\n[Завдання 1] Файл зашифровано у {encryptedFileName}");
            Console.WriteLine();

            byte[] dataToDecrypt = File.ReadAllBytes(encryptedFileName);
            byte[] decryptedData = VernamCipher(dataToDecrypt, key);
            File.WriteAllBytes(decryptedFileName, decryptedData);
            Console.WriteLine($"[Завдання 2] Розшифрований текст: {Encoding.UTF8.GetString(decryptedData)}");

            // --- ЗАВДАННЯ 3 ---
            Console.WriteLine("\n[Завдання 3] Дешифрування файлу encfile2026.dat...");
            string teacherFileName = "encfile2026.dat";

            if (File.Exists(teacherFileName))
            {
                byte[] cipherBytes = File.ReadAllBytes(teacherFileName);
                byte[] knownWord = Encoding.UTF8.GetBytes("Mit21");
                int keyLength = 5;

                for (int pos = 0; pos <= cipherBytes.Length - knownWord.Length; pos++)
                {
                    byte[] candidateKey = new byte[keyLength];

                    // Відновлюємо 5 байт ключа за формулою k = c ^ m
                    for (int j = 0; j < knownWord.Length; j++)
                    {
                        candidateKey[(pos + j) % keyLength] = (byte)(cipherBytes[pos + j] ^ knownWord[j]);
                    }

                    // Розшифровуємо файл цим ключем
                    byte[] plainBytes = VernamCipher(cipherBytes, candidateKey);
                    string plainText = Encoding.UTF8.GetString(plainBytes);

                    // Перевіряємо наявність відомої фрази "Mit21" та слова "University" (або пробілу)
                    if (plainText.Contains("Mit21") && plainText.Contains("University"))
                    {
                        Console.WriteLine($"\nЗнайдено ключ: \"{Encoding.UTF8.GetString(candidateKey)}\"");
                        Console.WriteLine("Розшифрований текст:");
                        Console.WriteLine("--------------------------------------------------");
                        Console.WriteLine(plainText);
                        Console.WriteLine("--------------------------------------------------");

                        File.WriteAllText("teacher_decrypted.txt", plainText, Encoding.UTF8);
                        break;
                    }
                }
            }
            else
            {
                Console.WriteLine($"Файл {teacherFileName} не знайдено.");
            }

            Console.WriteLine("\nНатисніть будь-яку клавішу для виходу...");
            Console.ReadKey();
        }
    }
}