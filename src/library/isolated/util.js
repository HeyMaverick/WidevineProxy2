export class Util {
    static b64 = {
        /* b64 String -> Uint8Array */
        decode: s => Uint8Array.from(atob(s), c => c.charCodeAt(0)),
        /* Uint8Array -> b64 String */
        encode: b => btoa(String.fromCharCode(...new Uint8Array(b)))
    };

    static isMixStream2Url(url) {
        return typeof url === "string" && /mix-stream2\.mpd(?:$|[?#])/i.test(url);
    }

    static mixStream2Key(url) {
        if (!url)
            return "";
        try {
            const parsed = new URL(url);
            return parsed.origin + parsed.pathname.replace(/\/+$/, "");
        } catch (e) {
            return String(url).split("?")[0].split("#")[0];
        }
    }

    static readWidevineDevice(b64Data) {
        const data = Util.b64.decode(b64Data);
        if (data.length < 7 || data[0] !== 0x57 || data[1] !== 0x56 || data[2] !== 0x44)
            throw new Error("Invalid WVD file: missing WVD magic");

        const version = data[3];
        const deviceType = data[4];
        let base = 7;

        const readBlob = () => {
            if (base + 2 > data.length)
                throw new Error("Invalid WVD file: truncated length");
            const len = (data[base++] << 8) | data[base++];
            if (base + len > data.length)
                throw new Error("Invalid WVD file: truncated data");
            const blob = data.subarray(base, base + len);
            base += len;
            return blob;
        };

        if (version === 3) {
            // WVD v3 (ChromeCDM 4.10.3112+): signing key, decryption key, client ID
            const signingKey = readBlob();
            const decryptionKey = readBlob();
            const id = readBlob();

            return {
                version: version,
                deviceType: deviceType,
                privateKey: Util.b64.encode(signingKey),
                decryptionKey: Util.b64.encode(decryptionKey),
                clientId: Util.b64.encode(id)
            }
        }

        if (version === 2) {
            // WVD v2: single private key, client ID
            const key = readBlob();
            const id = readBlob();

            return {
                version: version,
                deviceType: deviceType,
                privateKey: Util.b64.encode(key),
                decryptionKey: Util.b64.encode(key),
                clientId: Util.b64.encode(id)
            }
        }

        throw new Error(`Unsupported WVD version ${version}`);
    }
}