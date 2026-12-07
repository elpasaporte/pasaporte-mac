import Foundation

/// The little DER that PKCS#8, SEC 1, PKCS#1 and SubjectPublicKeyInfo need:
/// one element read at a time, and the few types written.
enum DER {
    static let tagInteger: UInt8 = 0x02
    static let tagBitString: UInt8 = 0x03
    static let tagOctetString: UInt8 = 0x04
    static let tagNull: UInt8 = 0x05
    static let tagOID: UInt8 = 0x06
    static let tagSequence: UInt8 = 0x30

    /// The encoded object identifiers this package meets, tag and length included.
    enum OID {
        static let ecPublicKey = Data([0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01])
        static let secp256r1 = Data([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07])
        static let ed25519 = Data([0x06, 0x03, 0x2b, 0x65, 0x70])
        static let rsaEncryption = Data([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01])
    }

    struct Element {
        let tag: UInt8
        let content: Data
        /// The whole element: tag, length and content.
        let encoded: Data

        /// The elements of a SEQUENCE (or of any constructed element).
        func children() throws(PasskeyError) -> [Element] {
            var reader = Reader(content)
            var out: [Element] = []
            while !reader.atEnd { out.append(try reader.next()) }
            return out
        }

        /// A non-negative INTEGER's value, big-endian, without the sign byte.
        func unsignedInteger() throws(PasskeyError) -> Data {
            guard tag == tagInteger, let first = content.first, first & 0x80 == 0 else {
                throw PasskeyError("expected a non-negative INTEGER")
            }
            let bytes = Data(content)
            return bytes.count > 1 && first == 0 ? bytes.dropFirst() : bytes
        }
    }

    struct Reader {
        private let bytes: Data
        private var offset: Int

        init(_ bytes: Data) {
            self.bytes = Data(bytes)
            offset = 0
        }

        var atEnd: Bool { offset >= bytes.count }

        mutating func next() throws(PasskeyError) -> Element {
            let start = offset
            guard offset + 2 <= bytes.count else { throw PasskeyError("truncated DER") }
            let tag = bytes[offset]
            var length = Int(bytes[offset + 1])
            offset += 2
            if length & 0x80 != 0 {
                let count = length & 0x7f
                guard (1...4).contains(count), offset + count <= bytes.count else {
                    throw PasskeyError("bad DER length")
                }
                length = bytes[offset..<offset + count].reduce(0) { $0 << 8 | Int($1) }
                offset += count
            }
            guard length <= bytes.count - offset else { throw PasskeyError("truncated DER") }
            let content = bytes.subdata(in: offset..<offset + length)
            offset += length
            return Element(tag: tag, content: content, encoded: bytes.subdata(in: start..<offset))
        }
    }

    static func parse(_ bytes: Data) throws(PasskeyError) -> Element {
        var reader = Reader(bytes)
        let element = try reader.next()
        guard reader.atEnd else { throw PasskeyError("trailing data after DER") }
        return element
    }

    static func element(_ tag: UInt8, _ content: Data) -> Data {
        var out = Data([tag])
        let count = content.count
        if count < 0x80 {
            out.append(UInt8(count))
        } else {
            let length = withUnsafeBytes(of: UInt32(count).bigEndian) { Data($0) }.drop { $0 == 0 }
            out.append(0x80 | UInt8(length.count))
            out += length
        }
        return out + content
    }

    static func sequence(_ parts: [Data]) -> Data { element(tagSequence, parts.reduce(Data(), +)) }

    /// A non-negative INTEGER from big-endian bytes.
    static func integer(_ unsigned: Data) -> Data {
        let trimmed = Data(unsigned.drop { $0 == 0 })
        let body = trimmed.isEmpty ? Data([0]) : trimmed
        return element(tagInteger, body.first! & 0x80 != 0 ? Data([0]) + body : body)
    }

    static func octetString(_ content: Data) -> Data { element(tagOctetString, content) }

    static func bitString(_ content: Data) -> Data { element(tagBitString, Data([0]) + content) }

    static let null = Data([tagNull, 0])

    static func explicit(_ number: UInt8, _ content: Data) -> Data { element(0xa0 | number, content) }
}
