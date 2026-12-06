export default [{
  files: ["polkit-dialog/*.js", "ssh-askpass/plugin/*.js"],
  ignores: ["**/test-model.js"],
  languageOptions: {
    sourceType: "script",
    globals: { Qt: "readonly", console: "readonly", module: "readonly", require: "readonly" },
  },
  rules: {
    "no-constant-binary-expression": "error",
    "no-dupe-keys": "error",
    "no-undef": "error",
    "no-unreachable": "error",
  },
}];
