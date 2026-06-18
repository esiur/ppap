//
// PPAP Research
// Ahmed Zamil (ahmed@esiur.com)
//

using Org.BouncyCastle.Crypto.Kems;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Esiur.PPAP
{
    internal class User
    {
        public byte[]? N;
        public byte[] U;
        public byte[] EK;
    }
}
