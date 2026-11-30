import DIDExampleHelpers
import Foundation

@main
struct IdentityExample {
  static func main() async {
    do {
      let result = try await ConsumerDemo.run(goldenUserDid: DemoConstants.goldenUserDid)
      try ConsumerDemo.validate(result)
      ConsumerDemo.printCLI(result)
    } catch {
      fputs("\nidentity example failed: \(error)\n", stderr)
      exit(1)
    }
  }
}