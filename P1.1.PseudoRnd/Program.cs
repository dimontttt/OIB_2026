using System;

namespace PseudoRnd
{
    internal class Program
    {
        static void Main()
        {
            Console.WriteLine("1. Same seed (1234):");
            Random r1 = new Random(1234);
            Random r2 = new Random(1234);
            for (int i = 0; i < 5; i++) Console.Write($"{r1.Next(1, 101)} ");
            Console.WriteLine();
            for (int i = 0; i < 5; i++) Console.Write($"{r2.Next(1, 101)} ");
            Console.WriteLine("\n-> Sequences are identical");

            Console.WriteLine("\n2.Different seed(5678):");
            Random r3 = new Random(5678);
            for (int i = 0; i < 5; i++) Console.Write($"{r3.Next(1, 101)} ");
            Console.WriteLine("\n-> Sequence changed");
        }
    }
}