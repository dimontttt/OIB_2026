using System;
using System.IO;
using System.Text;

namespace P6_RSA
{
    internal class Program
    {
        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.InputEncoding = Encoding.UTF8;

            while (true)
            {
                Console.WriteLine("\n--- Лабораторна робота №6: Асиметричне шифрування RSA ---");
                Console.WriteLine("1. Завдання 1: Шифрування RSA (ключі у пам'яті)");
                Console.WriteLine("2. Завдання 2: Шифрування RSA (ключі у контейнері CSP)");
                Console.WriteLine("3. Завдання 3-4 (Крок 1): Згенерувати свій відкритий ключ у XML");
                Console.WriteLine("4. Завдання 3-4 (Крок 2): Зашифрувати повідомлення чужим відкритим ключем");
                Console.WriteLine("5. Завдання 3-4 (Крок 3): Розшифрувати отриманий файл своїм закритим ключем");
                Console.WriteLine("6. Видалити ключі з контейнера CSP");
                Console.WriteLine("0. Вихід");
                Console.Write("Оберіть дію: ");

                string choice = Console.ReadLine();
                Console.WriteLine();

                try
                {
                    switch (choice)
                    {
                        case "1":
                            Task1_InMemory();
                            break;
                        case "2":
                            Task2_CspContainer();
                            break;
                        case "3":
                            Task3_GenerateMyKey();
                            break;
                        case "4":
                            Task3_EncryptForFriend();
                            break;
                        case "5":
                            Task3_DecryptMessage();
                            break;
                        case "6":
                            RsaCipher.DeleteKeyInCsp();
                            Console.WriteLine("Контейнер ключів очищено.");
                            break;
                        case "0":
                            return;
                        default:
                            Console.WriteLine("Невірний вибір.");
                            break;
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Помилка: " + ex.Message);
                }
            }
        }

        static void Task1_InMemory()
        {
            Console.Write("Введіть текст для шифрування: ");
            string text = Console.ReadLine();

            RsaCipher.AssignNewKeyInMemory();

            byte[] encrypted = RsaCipher.EncryptInMemory(Encoding.UTF8.GetBytes(text));
            byte[] decrypted = RsaCipher.DecryptInMemory(encrypted);

            Console.WriteLine("Зашифрований текст (Base64): " + Convert.ToBase64String(encrypted));
            Console.WriteLine("Розшифрований текст: " + Encoding.UTF8.GetString(decrypted));
        }

        static void Task2_CspContainer()
        {
            Console.Write("Введіть текст для шифрування: ");
            string text = Console.ReadLine();

            RsaCipher.AssignNewKeyInCsp();

            byte[] encrypted = RsaCipher.EncryptWithCsp(Encoding.UTF8.GetBytes(text));
            byte[] decrypted = RsaCipher.DecryptWithCsp(encrypted);

            Console.WriteLine("Зашифрований текст (Base64): " + Convert.ToBase64String(encrypted));
            Console.WriteLine("Розшифрований текст: " + Encoding.UTF8.GetString(decrypted));
        }

        static void Task3_GenerateMyKey()
        {
            Console.Write("Введіть назву файлу для відкритого ключа (наприклад, Ivanenko.xml): ");
            string fileName = Console.ReadLine();

            RsaCipher.GenerateOwnKeys(fileName);
            Console.WriteLine("Відкритий ключ збережено у файл: " + Path.GetFullPath(fileName));
            Console.WriteLine("Закритий ключ збережено у контейнер RsaContainer.");
        }

        static void Task3_EncryptForFriend()
        {
            Console.Write("Введіть ім'я XML-файлу відкритого ключа отримувача: ");
            string pubKeyPath = Console.ReadLine();

            Console.Write("Введіть текст вітання: ");
            string message = Console.ReadLine();

            Console.Write("Введіть ім'я файлу для збереження шифротексту (наприклад, msg_for_friend.dat): ");
            string outFile = Console.ReadLine();

            RsaCipher.EncryptDataToFile(pubKeyPath, Encoding.UTF8.GetBytes(message), outFile);
            Console.WriteLine("Повідомлення зашифровано та збережено у: " + Path.GetFullPath(outFile));
        }

        static void Task3_DecryptMessage()
        {
            Console.Write("Введіть ім'я зашифрованого файлу (наприклад, msg_for_me.dat): ");
            string cipherFile = Console.ReadLine();

            byte[] decryptedBytes = RsaCipher.DecryptDataFromFile(cipherFile);
            Console.WriteLine("Розшифроване повідомлення: " + Encoding.UTF8.GetString(decryptedBytes));
        }
    }
}