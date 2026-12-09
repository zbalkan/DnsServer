using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using DnsServerCore.Dns.Dnssec;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

const string zone = "example.test";
const DnssecAlgorithm algorithm = DnssecAlgorithm.MLDSA44;
int passed = 0;
var write = typeof(DnssecPrivateKey).GetMethod("WriteTo", BindingFlags.Instance | BindingFlags.NonPublic)
    ?? throw new InvalidOperationException("Private-key persistence method not found.");
var sign = typeof(DnssecPrivateKey).GetMethod("SignRRSet", BindingFlags.Instance | BindingFlags.NonPublic)
    ?? throw new InvalidOperationException("RRset signing method not found.");

void Check(bool condition, string name)
{
    if (!condition)
        throw new InvalidOperationException(name);
    passed++;
    Console.WriteLine("PASS: " + name);
}

DnssecPrivateKey RoundTrip(DnssecPrivateKey key)
{
    using var stream = new MemoryStream();
    using var writer = new BinaryWriter(stream, System.Text.Encoding.UTF8, true);
    write.Invoke(key, new object[] { writer });
    writer.Flush();
    stream.Position = 0;
    using var reader = new BinaryReader(stream, System.Text.Encoding.UTF8, true);
    var restored = DnssecPrivateKey.ReadFrom(reader);
    Check(stream.Position == stream.Length, "Private-key record consumed exactly");
    return restored;
}

DnsRRSIGRecordData Sign(DnssecPrivateKey key, IReadOnlyList<DnsResourceRecord> rrset)
{
    var rr = (DnsResourceRecord)sign.Invoke(key, new object[] { zone, rrset, 60u, 3600u })!;
    return (DnsRRSIGRecordData)rr.RDATA;
}

void CheckSignature(DnssecPrivateKey key, IReadOnlyList<DnsResourceRecord> rrset)
{
    var signature = Sign(key, rrset);
    var dnskey = new DnsResourceRecord(zone, DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600, key.DnsKey);
    Check(signature.Algorithm == algorithm && signature.Signature.Length == 2420, "ML-DSA-44 RRSIG profile");
    Check(signature.KeyTag == key.DnsKey.ComputedKeyTag, "RRSIG key tag");
    Check(signature.IsSignatureValid(rrset, new[] { dnskey }, out _), "RRset signature verifies through library");
}

var ksk = DnssecPrivateKey.Create(algorithm, DnssecPrivateKeyType.KeySigningKey);
var zsk = DnssecPrivateKey.Create(algorithm, DnssecPrivateKeyType.ZoneSigningKey);
var keyRecords = new[] {
    new DnsResourceRecord(zone, DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600, ksk.DnsKey),
    new DnsResourceRecord(zone, DnsResourceRecordType.DNSKEY, DnsClass.IN, 3600, zsk.DnsKey)
};
var addressRecords = new[] {
    new DnsResourceRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN, 3600, new DnsARecordData(IPAddress.Parse("192.0.2.1")))
};

foreach (var key in new[] { ksk, zsk })
{
    Check(key.Algorithm == algorithm && key.DnsKey.Protocol == 3 && key.DnsKey.PublicKey.RawPublicKey.Length == 1312, "ML-DSA-44 DNSKEY profile");
    var expectedFlags = DnsDnsKeyFlag.ZoneKey | (key.KeyType == DnssecPrivateKeyType.KeySigningKey ? DnsDnsKeyFlag.SecureEntryPoint : (DnsDnsKeyFlag)0);
    Check(key.DnsKey.Flags == expectedFlags, "DNSKEY flags match key role");
    var restored = RoundTrip(key);
    Check(restored.KeyType == key.KeyType && restored.Algorithm == key.Algorithm && restored.DnsKey.Equals(key.DnsKey), "Key identity survives persistence");
    CheckSignature(restored, key.KeyType == DnssecPrivateKeyType.KeySigningKey ? keyRecords : addressRecords);
}

foreach (var digestType in new[] { DnssecDigestType.SHA256, DnssecDigestType.SHA384 })
{
    var ds = ksk.DnsKey.CreateDS(zone, digestType);
    Check(ds.Algorithm == algorithm && ds.KeyTag == ksk.DnsKey.ComputedKeyTag && ksk.DnsKey.IsDnsKeyValid(zone, ds), "DS matches KSK: " + digestType);
}

var fixture = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_44, RandomNumberGenerator.GetBytes(32));
string Pem(MLDsaPrivateKeyParameters key) => PemEncoding.WriteString("PRIVATE KEY", PrivateKeyInfoFactory.CreatePrivateKeyInfo(key).GetEncoded());

foreach (var format in new[] { MLDsaPrivateKeyParameters.Format.SeedOnly, MLDsaPrivateKeyParameters.Format.SeedAndEncoding })
{
    var imported = DnssecPrivateKey.Create(algorithm, DnssecPrivateKeyType.ZoneSigningKey, Pem(fixture.WithPreferredFormat(format)));
    Check(imported.DnsKey.PublicKey.RawPublicKey.SequenceEqual(fixture.GetPublicKeyEncoded()), "Imported public-key identity: " + format);
    CheckSignature(RoundTrip(imported), addressRecords);
}

void RejectImport(string pem, string name)
{
    bool rejected = false;
    try
    {
        DnssecPrivateKey.Create(algorithm, DnssecPrivateKeyType.ZoneSigningKey, pem);
    }
    catch (ArgumentException)
    {
        rejected = true;
    }
    Check(rejected, name);
}

RejectImport(Pem(fixture.WithPreferredFormat(MLDsaPrivateKeyParameters.Format.EncodingOnly)), "Reject expanded-only import");
RejectImport(Pem(MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, RandomNumberGenerator.GetBytes(32))), "Reject wrong ML-DSA parameter set");

Console.WriteLine($"Authoritative foundation: {passed} checks passed.");
