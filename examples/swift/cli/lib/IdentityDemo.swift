import Foundation

/// Legacy entry — delegates to `ConsumerDemo` (aligned with JS examples).
public enum IdentityDemo {
  public typealias Result = ConsumerDemo.Result

  public static func run(audience: String = DemoConstants.audienceCLI) async throws -> Result {
    try await ConsumerDemo.run(audience: audience, goldenUserDid: DemoConstants.goldenUserDid)
  }

  public static func printCLI(_ result: Result) {
    ConsumerDemo.printCLI(result)
  }
}