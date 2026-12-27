// App's words. Nobody reads them here.
@dynamicMemberLookup public enum Localizations {
    public static subscript(dynamicMember name: String) -> String { name }
    public static subscript(dynamicMember name: String) -> (Any...) -> String { { "\(name) \($0)" } }
}
