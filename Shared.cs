//
// PPAP Research
// Ahmed Zamil 
//

using Geralt;
using Microsoft.Research.SEAL;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace Esiur.PPAP
{
    internal class Shared
    {
        // KEM Config
        public static MLKemParameters KEM = MLKemParameters.ml_kem_768;
        public static int SecretSize = 32;
        public static int ArgonType = Org.BouncyCastle.Crypto.Parameters.Argon2Parameters.Argon2id;
        public static int ArgonMemory = 49 * 1024; // in KB
        public static int ArgonIterations = 3;
        public static int ArgonParallelism = 1;

        // HE Config
        public static ulong PolyModulusDegree = 8192;
        public static double Scale = Math.Pow(2.0, 40);
        public static int[] Coeffs = [60, 40, 40, 60];

        // Test Config
        public static int TestIterations = 100; // The number of iterations to maintain a valid average.

        // Lookup
        public static byte[] NodeMask = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 0 };
        public static byte[] MaskedIdentity;
        public static int LookupParallelism = 4;

        public static byte[] Mask(byte[] username, byte[] mask)
        {
            var masked = new byte[username.Length + mask.Length];
            Buffer.BlockCopy(username, 0, masked, 0, username.Length);
            Buffer.BlockCopy(mask, 0, masked, username.Length, mask.Length);

            var sha3 = new Sha3Digest(SecretSize * 8); // 256 bits
            sha3.BlockUpdate(masked, 0, masked.Length);
            byte[] mu = new byte[sha3.GetDigestSize()];
            sha3.DoFinal(mu, 0);

            return mu;
        }

        public static byte[] SHA3(byte[] input)
        {
            var sha3 = new Sha3Digest(SecretSize * 8); // 256 bits
            sha3.BlockUpdate(input, 0, input.Length);
            byte[] mu = new byte[sha3.GetDigestSize()];
            sha3.DoFinal(mu, 0);
            return mu;
        }

        //public static byte[] SHA3(byte[] input)
        //{
        //    return SHA3_256.HashData(input);
        //}

        public static (byte[], byte[]) Gen()
        {
            var random = new RandomGenerator();
            var keyGenParameters = new MLKemKeyGenerationParameters(random, Shared.KEM);

            var kyberKeyPairGenerator = new MLKemKeyPairGenerator();
            kyberKeyPairGenerator.Init(keyGenParameters);

            var keys = kyberKeyPairGenerator.GenerateKeyPair();
            return ((keys.Private as MLKemPrivateKeyParameters).GetEncoded(),
                (keys.Public as MLKemPublicKeyParameters).GetEncoded());
        }

        public static byte[] Random(int size)
        {
            var random = new Random();
            var rt = new byte[size];
            random.NextBytes(rt);
            return rt;
        }

        public static byte[] Encpas(byte[] ek, byte[] secret)
        {
            var encpaulator = new MLKemEncapsulator(Shared.KEM);
            encpaulator.Init(MLKemPublicKeyParameters.FromEncoding(Shared.KEM, ek));

            var cipher = new byte[encpaulator.EncapsulationLength];
            encpaulator.Encapsulate(cipher, 0, cipher.Length, secret, 0, secret.Length);

            return cipher;
        }

        public static byte[] Decaps(byte[] dk, byte[] cipher, int length)
        {
            var decapsulator = new MLKemDecapsulator(Shared.KEM);
            decapsulator.Init(MLKemPrivateKeyParameters.FromEncoding(Shared.KEM, dk));

            var secret = new byte[length];
            decapsulator.Decapsulate(cipher, 0, cipher.Length, secret, 0, length);
            return secret;
        }

   


        public static (byte[], byte[]) GenS(byte[] username, byte[] password, byte[] registrationNonce)
        {

            var secret = new byte[username.Length + password.Length + registrationNonce.Length];
            Buffer.BlockCopy(username, 0, secret, 0, username.Length);
            Buffer.BlockCopy(password, 0, secret, username.Length, password.Length);
            Buffer.BlockCopy(registrationNonce, 0, secret, username.Length + password.Length, registrationNonce.Length);

            var output = new byte[64];
            Argon2id.DeriveKey(output, secret, registrationNonce, ArgonIterations, ArgonMemory * 1024);

            //var argon2 = new Argon2BytesGenerator();
            //var argon2params = new Org.BouncyCastle.Crypto.Parameters.Argon2Parameters.Builder(ArgonType)
            //    .WithSalt(registrationNonce)
            //    .WithMemoryAsKB(ArgonMemory)
            //    .WithIterations(ArgonIterations)
            //    .WithParallelism(ArgonParallelism)
            //    .Build();

            //argon2.Init(argon2params);
            //var output2 = new byte[64];
            //argon2.GenerateBytes(secret, output2);


            var random = new DeterministicGenerator(output);
            var keyGenParameters = new MLKemKeyGenerationParameters(random, Shared.KEM);

            var kyberKeyPairGenerator = new MLKemKeyPairGenerator();
            kyberKeyPairGenerator.Init(keyGenParameters);

            var keys = kyberKeyPairGenerator.GenerateKeyPair();
            return ((keys.Private as MLKemPrivateKeyParameters).GetEncoded(),
                (keys.Public as MLKemPublicKeyParameters).GetEncoded());

        }

        //public static (byte[], byte[]) GenS3(byte[] username, byte[] password, byte[] registrationNonce)
        //{

        //    var secret = new byte[username.Length + password.Length + registrationNonce.Length];
        //    Buffer.BlockCopy(username, 0, secret, 0, username.Length);
        //    Buffer.BlockCopy(password, 0, secret, username.Length, password.Length);
        //    Buffer.BlockCopy(registrationNonce, 0, secret, username.Length + password.Length, registrationNonce.Length);


        //    var a = PasswordBasedKeyDerivationAlgorithm.Argon2id(ArgonConfig);
        //    var output = a.DeriveBytes(secret, registrationNonce, 64);

        //    var random = new DeterministicGenerator(output);
        //    var keyGenParameters = new MLKemKeyGenerationParameters(random, Shared.KEM);

        //    var kyberKeyPairGenerator = new MLKemKeyPairGenerator();
        //    kyberKeyPairGenerator.Init(keyGenParameters);

        //    var keys = kyberKeyPairGenerator.GenerateKeyPair();
        //    return ((keys.Private as MLKemPrivateKeyParameters).GetEncoded(),
        //        (keys.Public as MLKemPublicKeyParameters).GetEncoded());

        //}

        public static (byte[], byte[]) GenS2(byte[] username, byte[] password, byte[] registrationNonce)
        {
            var argon2 = new Argon2BytesGenerator();
            var argon2params = new Org.BouncyCastle.Crypto.Parameters.Argon2Parameters.Builder(ArgonType)
                .WithSalt(registrationNonce)
                .WithMemoryAsKB(ArgonMemory)
                .WithIterations(ArgonIterations)
                .WithParallelism(ArgonParallelism)
                .Build();

            argon2.Init(argon2params);

            var secret = new byte[username.Length + password.Length + registrationNonce.Length];
            Buffer.BlockCopy(username, 0, secret, 0, username.Length);
            Buffer.BlockCopy(password, 0, secret, username.Length, password.Length);
            Buffer.BlockCopy(registrationNonce, 0, secret, username.Length + password.Length, registrationNonce.Length);

            var output = new byte[64];
            argon2.GenerateBytes(secret, output);

            var random = new DeterministicGenerator(output);
            var keyGenParameters = new MLKemKeyGenerationParameters(random, Shared.KEM);

            var kyberKeyPairGenerator = new MLKemKeyPairGenerator();
            kyberKeyPairGenerator.Init(keyGenParameters);

            var keys = kyberKeyPairGenerator.GenerateKeyPair();
            return ((keys.Private as MLKemPrivateKeyParameters).GetEncoded(),
                (keys.Public as MLKemPublicKeyParameters).GetEncoded());
        }

        public static byte[] KDF(byte[][] secrets)
        {
            var list = new List<byte>();
            foreach (var secret in secrets)
                list.AddRange(secret);

            return SHA3(list.ToArray());
        }

        public static void PrintParameters(SEALContext context)
        {
            // Verify parameters
            if (null == context)
            {
                throw new ArgumentNullException("context is not set");
            }
            SEALContext.ContextData contextData = context.KeyContextData;

            /*
            Which scheme are we using?
            */
            string schemeName = null;
            switch (contextData.Parms.Scheme)
            {
                case SchemeType.BFV:
                    schemeName = "BFV";
                    break;
                case SchemeType.CKKS:
                    schemeName = "CKKS";
                    break;
                case SchemeType.BGV:
                    schemeName = "BGV";
                    break;
                default:
                    throw new ArgumentException("unsupported scheme");
            }

            Console.WriteLine("/");
            Console.WriteLine("| Encryption parameters:");
            Console.WriteLine($"|   Scheme: {schemeName}");
            Console.WriteLine("|   PolyModulusDegree: {0}",
                contextData.Parms.PolyModulusDegree);

            /*
            Print the size of the true (product) coefficient modulus.
            */
            Console.Write("|   CoeffModulus size: {0} (",
                contextData.TotalCoeffModulusBitCount);
            List<Modulus> coeffModulus =
                (List<Modulus>)contextData.Parms.CoeffModulus;
            for (int i = 0; i < coeffModulus.Count - 1; i++)
            {
                Console.Write($"{coeffModulus[i].BitCount} + ");
            }
            Console.WriteLine($"{coeffModulus.Last().BitCount}) bits");

            /*
            For the BFV scheme print the PlainModulus parameter.
            */
            if (contextData.Parms.Scheme == SchemeType.BFV)
            {
                Console.WriteLine("|   PlainModulus: {0}",
                    contextData.Parms.PlainModulus.Value);
            }

            Console.WriteLine("\\");
        }

        /// <summary>
        /// Helper function: Prints a vector of floating-point values.
        /// </summary>
        public static void PrintVector<T>(
            IEnumerable<T> vec, int printSize = 4, int prec = 3)
        {
            string numFormat = string.Format("{{0:N{0}}}", prec);
            T[] veca = vec.ToArray();
            int slotCount = veca.Length;
            Console.WriteLine();
            if (slotCount <= 2 * printSize)
            {
                Console.Write("    [");
                for (int i = 0; i < slotCount; i++)
                {
                    Console.Write(" " + string.Format(numFormat, veca[i]));
                    if (i != (slotCount - 1))
                        Console.Write(",");
                    else
                        Console.Write(" ]");
                }
                Console.WriteLine();
            }
            else
            {
                Console.Write("    [");
                for (int i = 0; i < printSize; i++)
                {
                    Console.Write(" " + string.Format(numFormat, veca[i]) + ", ");
                }
                if (veca.Length > 2 * printSize)
                {
                    Console.Write(" ...");
                }
                for (int i = slotCount - printSize; i < slotCount; i++)
                {
                    Console.Write(", " + string.Format(numFormat, veca[i]));
                }
                Console.WriteLine(" ]");
            }
            Console.WriteLine();
        }

    }
}
