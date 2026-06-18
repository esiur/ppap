//
// PPAP Research
// Ahmed Zamil (ahmed@esiur.com)
//

using Microsoft.Research.SEAL;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Esiur.PPAP
{
    public class ApproxMatch
    {
        public static Ciphertext Subtract(Ciphertext C0, Ciphertext CN, SEALContext context)
        {
            var evaluator = new Evaluator(context);

            var d = new Ciphertext();
            evaluator.Sub(C0, CN, d);
            return d;
        }

        public static double[] DistancePlain(string w0, string wn)
        {
            var p0 = Encoding.ASCII.GetBytes(w0);
            var pn = Encoding.ASCII.GetBytes(wn);

            var rt = new double[p0.Length];

            for (var i = 0; i < p0.Length; i++)
            {
                rt[i] = (double)(p0[i] - pn[i]) / 128;
            }

            return rt;
        }

        public static byte[] AddNoise(Ciphertext c, double n, int length, SEALContext context)
        {

            var evaluator = new Evaluator(context);

            var encoder = new CKKSEncoder(context);

            var r = new Plaintext();
 
            var pn = new double[length];
            for (var i = 0; i < length; i++)
                pn[i] = n;

            encoder.Encode(n, Shared.Scale, r);

            var cd = new Ciphertext();

            evaluator.AddPlain(c, r, cd);

            var ms = new MemoryStream();
            cd.Save(ms);
            return ms.ToArray();
        }


        public static Ciphertext Encrypt(string answer, byte[] secretKey, SEALContext context)
        {
            var a0 = Encoding.ASCII.GetBytes(answer).Select(x => (double)x / 128).ToArray();

            //var context = SharedContext;// CreateContext();

            var encoder = new CKKSEncoder(context);

            var plain = new Plaintext();
 
            encoder.Encode(a0, Shared.Scale, plain);

            var sk = new PublicKey();
            var ms = new MemoryStream(secretKey);
            sk.Load(context, ms);
            var encryptor = new Encryptor(context, sk);

            var ciphertext = new Ciphertext();
            encryptor.Encrypt(plain, ciphertext);


            return ciphertext;
        }

        public static double[] Decrypt(byte[] ciphertext, byte[] secretKey, int length, SEALContext context)
        {

            var sk = new SecretKey();
            var ms = new MemoryStream(secretKey);
            sk.Load(context, ms);
            var decryptor = new Decryptor(context, sk);

            var plain = new Plaintext();
            var cipher = new Ciphertext();
            ms = new MemoryStream(ciphertext);
            cipher.Load(context, ms);
            decryptor.Decrypt(cipher, plain);

            var encoder = new CKKSEncoder(context);
            var output = new List<double>();
            encoder.Decode(plain, output);

            return output.ToArray();//.ToArray().Average();
            //return Encoding.ASCII.GetString(output.Take(length).Select(x => (byte)Math.Round(x * 128)).ToArray());
        }

        public static (byte[], byte[], byte[], byte[]) HGen()
        {
            var parms = new EncryptionParameters(SchemeType.CKKS);
            
            parms.PolyModulusDegree =Shared.PolyModulusDegree;
            parms.CoeffModulus = CoeffModulus.Create(
                Shared.PolyModulusDegree, Shared.Coeffs);

            using SEALContext context = new SEALContext(parms);
            Shared.PrintParameters(context);


            using KeyGenerator keygen = new KeyGenerator(context);
            using SecretKey secretKey = keygen.SecretKey;
            keygen.CreatePublicKey(out PublicKey publicKey);
            var ms = new MemoryStream();
            publicKey.Save(ms);
            var pk = ms.ToArray();

            keygen.CreateRelinKeys(out RelinKeys relinKeys);

            ms = new MemoryStream();
            relinKeys.Save(ms);
            var rk = ms.ToArray();

            keygen.CreateGaloisKeys(out GaloisKeys galoisKeys);
            ms = new MemoryStream();
            galoisKeys.Save(ms);
            var gk = ms.ToArray();

            ms = new MemoryStream();
            keygen.SecretKey.Save(ms);
            var sk = ms.ToArray();

            return (sk, pk, rk, gk);

        }

        //public static void CreateContext()
        //{
        //    SharedContext = GetContext();
        //}

        public static SEALContext GetContext()
        {
            using EncryptionParameters parms = new EncryptionParameters(SchemeType.CKKS);

            ulong polyModulusDegree = Shared.PolyModulusDegree;
            parms.PolyModulusDegree = polyModulusDegree;
            parms.CoeffModulus = CoeffModulus.Create(
                polyModulusDegree, Shared.Coeffs);

            return new SEALContext(parms);
        }


    }
}
