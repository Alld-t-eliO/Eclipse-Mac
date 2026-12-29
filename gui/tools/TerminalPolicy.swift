// Compiled in SwiftTerm so the parser is configured under its own lock.
extension LocalProcessTerminalView {
    public func restrictSessionOutput() {
        withTerminal { terminal in
            for code in [52, 5522, 1337] {
                terminal.registerOscHandler(code: code) { _ in }
            }
        }
    }
}
