class Widget {
  constructor(private sanitizer: any) {}
  trustHtml() {
    return this.sanitizer.bypassSecurityTrustHtml(location.hash); // expect-finding: js.client-template-injection covers: Angular DomSanitizer
  }
  trustUrl() {
    return this.sanitizer.bypassSecurityTrustResourceUrl(document.referrer); // expect-finding: js.client-template-injection
  }
}
function vueCompile() {
  return Vue.compile(location.hash); // expect-finding: js.client-template-injection covers: Vue
}
// Hardened: constant markup.
function trustConstant(sanitizer: any) {
  return sanitizer.bypassSecurityTrustHtml("<b>ok</b>");
}
// Depth parity (phase 5): AngularJS $sce marks a tainted value as trusted.
function sceTrust($sce: any) {
  return $sce.trustAsHtml(location.hash); // expect-finding: js.client-template-injection covers: AngularJS $sce
}
function sceTrustUrl($sce: any) {
  return $sce.trustAsResourceUrl(document.referrer); // expect-finding: js.client-template-injection covers: AngularJS $sce
}
// Hardened: constant markup, or the value passed through $sanitize first.
function sceConstant($sce: any) {
  return $sce.trustAsHtml("<b>ok</b>");
}
function sceSanitized($sce: any, $sanitize: any) {
  return $sce.trustAsHtml($sanitize(location.hash));
}
