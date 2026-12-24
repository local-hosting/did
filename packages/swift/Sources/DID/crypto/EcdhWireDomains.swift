import Foundation

public let defaultEcdhAesGcmHkdfSalt = "identity-ecdh-aesgcm-v1"
public let defaultEcdhAesGcmHkdfInfo = "encryption-key"

private let ecdhLock = NSLock()
private var ecdhSaltUtf8 = defaultEcdhAesGcmHkdfSalt
private var ecdhInfoUtf8 = defaultEcdhAesGcmHkdfInfo

public func configureEcdhWireDomains(saltUtf8: String, infoUtf8: String = defaultEcdhAesGcmHkdfInfo) {
  ecdhLock.lock()
  ecdhSaltUtf8 = saltUtf8
  ecdhInfoUtf8 = infoUtf8
  ecdhLock.unlock()
}

func ecdhAesGcmHkdfSaltData() -> Data {
  ecdhLock.lock()
  defer { ecdhLock.unlock() }
  return Data(ecdhSaltUtf8.utf8)
}

func ecdhAesGcmHkdfInfoData() -> Data {
  ecdhLock.lock()
  defer { ecdhLock.unlock() }
  return Data(ecdhInfoUtf8.utf8)
}