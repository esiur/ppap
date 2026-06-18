using Esiur.Data;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Esiur.PPAP
{
    public enum AuthenticationMode
    {
        Anonymous,
        Credentials,
        HEK,
    }

    public class Node
    {
        AuthenticationMode local;
        AuthenticationMode remote;

        int step;

        public byte[] Ul, Ur, P; // username, password
        byte[] EK, DK; // KEM keypair
        byte[] EKe, DKe; // Ephmerial KEM keypair
        byte[] Ml, Mr; // masking nonce
        byte[] Se = new byte[Shared.SecretSize]; // session Ephmerial secret
        byte[] Sl = new byte[Shared.SecretSize], Sr = new byte[Shared.SecretSize]; // session key

        public byte[] SK;

        bool initiator = false;

        //MLKemDecapsulator eDecpasulator;

        Dictionary<string, User> users = new();

        Random random = new Random();


        User Lookup(byte[] mu) => users[Encoding.UTF8.GetString(mu)];

        User user;

        public Node(AuthenticationMode localMode, AuthenticationMode remoteMode, bool initiator, byte[] maskingNonce)
        {
            Ml = maskingNonce;
            local = localMode;
            remote = remoteMode;
            this.initiator = initiator;

            random.NextBytes(Sl);

            if (initiator)
            {
                (DKe, EKe) = Shared.Gen();
            }
            else
            {
                random.NextBytes(Se);
            }
        }

        public void InitHEK(byte[] username, byte[] ek, byte[] dk)
        {
            Ul = username;
            EK = ek;
            DK = dk;
        }

        public void InitCredentials(byte[] username, byte[] passowrd)
        {
            Ul = username;
            P = passowrd;
        }
 
        public void Register(byte[] username, byte[] ek, byte[]? registrationNonce = null)
        {
            var mask = Encoding.UTF8.GetString(Shared.Mask(username, Ml));
            users.Add(mask, new User() { U = username, N = registrationNonce, EK = ek });
        }

        public byte[][]? Authenticate(byte[][]? arguments)
        {
            step++;

            if (initiator)
            {
                if (step == 1)
                {
                    //   Console.WriteLine("Initiator: "
                    if (local == AuthenticationMode.Anonymous && remote == AuthenticationMode.Credentials
                        || local == AuthenticationMode.Anonymous && remote == AuthenticationMode.HEK
                        || local == AuthenticationMode.Credentials && remote == AuthenticationMode.Credentials
                        || local == AuthenticationMode.Credentials && remote == AuthenticationMode.HEK
                        || local == AuthenticationMode.HEK && remote == AuthenticationMode.Credentials
                        || local == AuthenticationMode.HEK && remote == AuthenticationMode.HEK)
                        return new byte[][] { EKe, Ml };
                    else if (local == AuthenticationMode.Credentials && remote == AuthenticationMode.Anonymous
                        || local == AuthenticationMode.HEK && remote == AuthenticationMode.Anonymous)
                        return new byte[][] { EKe };
                }
                else if (step == 2)
                {
                    if (local == AuthenticationMode.Credentials && remote == AuthenticationMode.Anonymous)
                    {
                        var Ce = arguments[0];
                        Mr = arguments[1];

                        Se = Shared.Decaps(DKe, Ce, Shared.SecretSize);
                        var mu = Shared.Mask(Ul, Mr);

                        return new byte[][] { mu };
                    }
                    else if (local == AuthenticationMode.HEK && remote == AuthenticationMode.Anonymous)
                    {
                        var Ce = arguments[0];
                        Mr = arguments[1];
                        Se = Shared.Decaps(DKe, Ce, Shared.SecretSize);

                        var mu = Shared.Mask(Ul, Mr);

                        return new byte[][] { mu };
                    }
                    else if (local == AuthenticationMode.Credentials && remote == AuthenticationMode.Credentials)
                    {
                        var Ce = arguments[0];
                        Mr = arguments[1];
                        var MUb = arguments[2];

                        Se = Shared.Decaps(DKe, Ce, Shared.SecretSize);

                        user = Lookup(MUb);

                        var Ca = Shared.Encpas(user.EK, Sl);
                        var mu = Shared.Mask(Ul, Mr);

                        return new byte[][] { mu, Ca, user.N };

                    }
                    else if (local == AuthenticationMode.Credentials && remote == AuthenticationMode.HEK)
                    {
                        var Ce = arguments[0];
                        Mr = arguments[1];
                        var MUb = arguments[2];

                        Se = Shared.Decaps(DKe, Ce, Shared.SecretSize);

                        user = Lookup(MUb);

                        var Ca = Shared.Encpas(user.EK, Sl);
                        var mu = Shared.Mask(Ul, Mr);

                        return new byte[][] { mu, Ca };

                    }
                    else if (local == AuthenticationMode.HEK && remote == AuthenticationMode.HEK)
                    {
                        var Ce = arguments[0];
                        Mr = arguments[1];
                        var MUb = arguments[2];

                        Se = Shared.Decaps(DKe, Ce, Shared.SecretSize);

                        user = Lookup(MUb);

                        var Ca = Shared.Encpas(user.EK, Sl);
                        var mu = Shared.Mask(Ul, Mr);

                        return new byte[][] { mu, Ca };

                    }
                    else if (local == AuthenticationMode.HEK && remote == AuthenticationMode.Credentials)
                    {
                        var Ce = arguments[0];
                        Mr = arguments[1];
                        var MUb = arguments[2];

                        Se = Shared.Decaps(DKe, Ce, Shared.SecretSize);

                        user = Lookup(MUb);

                        var Ca = Shared.Encpas(user.EK, Sl);
                        var mu = Shared.Mask(Ul, Mr);

                        return new byte[][] { mu, Ca, user.N };
                    }
                    else if (local == AuthenticationMode.Anonymous && remote == AuthenticationMode.Credentials)
                    {
                        var Ce = arguments[0];
                        var MUb = arguments[1];

                        Se = Shared.Decaps(DKe, Ce, Shared.SecretSize);

                        user = Lookup(MUb);

                        var Ca = Shared.Encpas(user.EK, Sl);

                        SK = Shared.KDF(new byte[][] { Se, Sl, Ml, user.N, user.U });

                        return new byte[][] {Ca, user.N};
                    }
                    else if (local == AuthenticationMode.Anonymous && remote == AuthenticationMode.HEK)
                    {
                        var Ce = arguments[0];
                        var MUb = arguments[1];

                        Se = Shared.Decaps(DKe, Ce, Shared.SecretSize);

                        user = Lookup(MUb);

                        var Ca = Shared.Encpas(user.EK, Sl);

                        SK = Shared.KDF(new byte[][] { Se, Sl, Ml, user.U });

                        return new byte[][] { Ca };
                    }

                }
                else if (step == 3)
                {
                    if (local == AuthenticationMode.Credentials && remote == AuthenticationMode.Anonymous)
                    {
                        var Cb = arguments[0];
                        var Na = arguments[1];

                        (DK, EK) = Shared.GenS(Ul, P, Na);
                        //var decapsulator = new MLKemDecapsulator(Shared.KEM);
                        //decapsulator.Init(kp.Private);

                        //decapsulator.Decapsulate(Cb, 0, Cb.Length, Sr, 0, Sr.Length);

                        Sr = Shared.Decaps(DK, Cb, Shared.SecretSize);

                        SK = Shared.KDF(new byte[][] { Se, Sr, Mr, Na, Ul });

                    }

                    else if (local == AuthenticationMode.HEK && remote == AuthenticationMode.Anonymous)
                    {
                        var Cb = arguments[0];

                        var decapsulator = new MLKemDecapsulator(Shared.KEM);
                        decapsulator.Init(MLKemPrivateKeyParameters.FromEncoding(Shared.KEM, DK));

                        decapsulator.Decapsulate(Cb, 0, Cb.Length, Sr, 0, Sr.Length);

                        SK = Shared.KDF(new byte[][] { Se, Sr, Mr, Ul });

                    }
                    else if (local == AuthenticationMode.Credentials && remote == AuthenticationMode.Credentials)
                    {
                        var Cb = arguments[0];
                        var Na = arguments[1];

                        (DK, EK) = Shared.GenS(Ul, P, Na);

                        Sr = Shared.Decaps(DK, Cb, Shared.SecretSize);

                        SK = Shared.KDF(new byte[][] { Se, Sl, Sr, Ml, Mr, Na, user.N, Ul, user.U });

                    }
                    else if (local == AuthenticationMode.Credentials && remote == AuthenticationMode.HEK)
                    {
                        var Cb = arguments[0];
                        var Na = arguments[1];

                        (DK, EK) = Shared.GenS(Ul, P, Na);

                        Sr = Shared.Decaps(DK, Cb, Shared.SecretSize);

                        SK = Shared.KDF(new byte[][] { Se, Sl, Sr, Ml, Mr, Na, Ul, user.U });

                    }
                    else if (local == AuthenticationMode.HEK && remote == AuthenticationMode.HEK)
                    {
                        var Cb = arguments[0];

                        Sr = Shared.Decaps(DK, Cb, Shared.SecretSize);

                        SK = Shared.KDF(new byte[][] { Se, Sl, Sr, Ml, Mr, Ul, user.U });

                    }
                    else if (local == AuthenticationMode.HEK && remote == AuthenticationMode.Credentials)
                    {
                        var Cb = arguments[0];

                        Sr = Shared.Decaps(DK, Cb, Shared.SecretSize);

                        SK = Shared.KDF(new byte[][] { Se, Sl, Sr, Ml, Mr, user.N, Ul, user.U });

                    }

                    return null;

                }
            }
            else
            {
                if (step == 1)
                {
                    if (local == AuthenticationMode.Anonymous && remote == AuthenticationMode.Credentials
                        || local == AuthenticationMode.Anonymous && remote == AuthenticationMode.HEK)
                    {
                        var eke = arguments[0];
                        var Ce = Shared.Encpas(eke, Se);

                        return new byte[][] { Ce, Ml };
                    }
                    else if (local == AuthenticationMode.Credentials && remote == AuthenticationMode.Credentials)
                    {
                        var eke = arguments[0];
                        Mr = arguments[1];

                        var Ce = Shared.Encpas(eke, Se);

                        var mu = Shared.Mask(Ul, Mr);

                        return new byte[][] { Ce, Ml, mu };

                    }
                    else if (local == AuthenticationMode.HEK && remote == AuthenticationMode.Credentials)
                    {
                        var eke = arguments[0];
                        Mr = arguments[1];

                        var Ce = Shared.Encpas(eke, Se);

                        var mu = Shared.Mask(Ul, Mr);

                        return new byte[][] { Ce, Ml, mu };

                    }
                    else if (local == AuthenticationMode.HEK && remote == AuthenticationMode.HEK)
                    {
                        var eke = arguments[0];
                        Mr = arguments[1];

                        var Ce = Shared.Encpas(eke, Se);

                        var mu = Shared.Mask(Ul, Mr);

                        return new byte[][] { Ce, Ml, mu };
                    }

                    else if (local == AuthenticationMode.Credentials && remote == AuthenticationMode.HEK)
                    {
                        var eke = arguments[0];
                        Mr = arguments[1];

                        var Ce = Shared.Encpas(eke, Se);

                        var mu = Shared.Mask(Ul, Mr);

                        return new byte[][] { Ce, Ml, mu };
                    }
                    else if (local == AuthenticationMode.Credentials && remote == AuthenticationMode.Anonymous)
                    {
                        var eke = arguments[0];
                        Mr = arguments[1];

                        var Ce = Shared.Encpas(eke, Se);

                        var MUb = Shared.Mask(Ul, Mr);

                        return new byte[][] { Ce, MUb };

                    }

                    else if (local == AuthenticationMode.HEK && remote == AuthenticationMode.Anonymous)
                    {
                        var eke = arguments[0];
                        Mr = arguments[1];

                        var Ce = Shared.Encpas(eke, Se);

                        var MUb = Shared.Mask(Ul, Mr);

                        return new byte[][] { Ce, MUb };

                    }
                }
                else if (step == 2)
                {
                    if (local == AuthenticationMode.Anonymous && remote == AuthenticationMode.Credentials)
                    {
                        var mu = arguments[0];
                        user = Lookup(mu);

                        var Cb = Shared.Encpas(user.EK, Sl);
                        SK = Shared.KDF(new byte[][] { Se, Sl, Ml, user.N, user.U });

                        return new byte[][] { Cb, user.N };
                    }
                    else if (local == AuthenticationMode.Anonymous && remote == AuthenticationMode.HEK)
                    {
                        var mu = arguments[0];
                        user = Lookup(mu);

                        var Cb = Shared.Encpas(user.EK, Sl);

                        SK = Shared.KDF(new byte[][] { Se, Sl, Ml, user.U });

                        return new byte[][] { Cb };
                    }
                    else if (local == AuthenticationMode.Credentials && remote == AuthenticationMode.Credentials)
                    {
                        var MUa = arguments[0];
                        var Ca = arguments[1];
                        var Nb = arguments[2];

                        (DK, EK) = Shared.GenS(Ul, P, Nb);

                        Sr = Shared.Decaps(DK, Ca, Shared.SecretSize);
                        user = Lookup(MUa);

                        var Cb = Shared.Encpas(user.EK, Sl);

                        SK = Shared.KDF(new byte[][] { Se, Sr, Sl, Mr, Ml, user.N, Nb, user.U, Ul });

                        return new byte[][] { Cb, user.N };
                    }
                    else if (local == AuthenticationMode.HEK && remote == AuthenticationMode.Credentials)
                    {
                        var MUa = arguments[0];
                        var Ca = arguments[1];

                        Sr = Shared.Decaps(DK, Ca, Shared.SecretSize);
                        user = Lookup(MUa);

                        var Cb = Shared.Encpas(user.EK, Sl);

                        SK = Shared.KDF(new byte[][] { Se, Sr, Sl, Mr, Ml, user.N, user.U, Ul });

                        return new byte[][] { Cb, user.N };

                    }
                    else if (local == AuthenticationMode.HEK && remote == AuthenticationMode.HEK)
                    {
                        var MUa = arguments[0];
                        var Ca = arguments[1];

                        Sr = Shared.Decaps(DK, Ca, Shared.SecretSize);
                        user = Lookup(MUa);

                        var Cb = Shared.Encpas(user.EK, Sl);

                        SK = Shared.KDF(new byte[][] { Se, Sr, Sl, Mr, Ml, user.U, Ul });

                        return new byte[][] { Cb };

                    }
                    else if (local == AuthenticationMode.Credentials && remote == AuthenticationMode.HEK)
                    {
                        var MUa = arguments[0];
                        var Ca = arguments[1];
                        var Nb = arguments[2];

                        (DK, EK) = Shared.GenS(Ul, P, Nb);

                        Sr = Shared.Decaps(DK, Ca, Shared.SecretSize);
                        user = Lookup(MUa);

                        var Cb = Shared.Encpas(user.EK, Sl);

                        SK = Shared.KDF(new byte[][] { Se, Sr, Sl, Mr, Ml, Nb, user.U, Ul });

                        return new byte[][] { Cb };

                    }
                    else if (local == AuthenticationMode.Credentials && remote == AuthenticationMode.Anonymous)
                    {
                        var Ca = arguments[0];
                        var Nb = arguments[1];

                        (DK, EK) = Shared.GenS(Ul, P, Nb);

                        Sr = Shared.Decaps(DK, Ca, Shared.SecretSize);

                        SK = Shared.KDF(new byte[][] { Se, Sr, Mr, Nb, Ul });

                        return null;

                    }
                    else if (local == AuthenticationMode.HEK && remote == AuthenticationMode.Anonymous)
                    {
                        var Ca = arguments[0];

                        Sr = Shared.Decaps(DK, Ca, Shared.SecretSize);

                        SK = Shared.KDF(new byte[][] { Se, Sr, Mr, Ul });

                        return null;

                    }

                }
            }

            throw new NotImplementedException();
        }
    }
}