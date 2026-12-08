function lodashMerge(req: any, config: any) {
  _.merge(config, req.body); // expect-finding: js.prototype-pollution covers: lodash
}
function lodashSet(req: any, obj: any) {
  _.set(obj, req.query.path, req.query.value); // expect-finding: js.prototype-pollution
}
function jqueryDeep(req: any, target: any) {
  $.extend(true, target, req.body); // expect-finding: js.prototype-pollution covers: jQuery
}
function deepMerge(req: any, base: any) {
  return deepmerge(base, req.body); // expect-finding: js.prototype-pollution covers: deepmerge
}
// Hardened: a shallow copy of a validated, fixed set of keys.
function pick(req: any) {
  return { name: String(req.body.name) };
}
// Depth parity (phase 5): dot-prop / set-value assign by a tainted path.
import { setProperty, getProperty } from "dot-prop";
import assignPath from "set-value";
function dotPropSet(req: any, obj: any) {
  dotProp.set(obj, req.query.path, req.query.value); // expect-finding: js.prototype-pollution covers: dot-prop
}
function dotPropSetProperty(req: any, obj: any) {
  setProperty(obj, req.body.key, req.body.value); // expect-finding: js.prototype-pollution covers: dot-prop
}
function setValuePath(req: any, obj: any) {
  assignPath(obj, req.body.key, req.body.value); // expect-finding: js.prototype-pollution covers: dot-prop
}
// Hardened: a constant path (only the value is tainted); a read by path;
// an ordinary setValue (a form library's) that is not set-value.
function dotPropConstant(req: any, obj: any) {
  dotProp.set(obj, "profile.name", req.body.name);
  assignPath(obj, "profile.name", req.body.name);
  return getProperty(obj, req.query.path);
}
function formSetValue(req: any, form: any) {
  form.setValue("name", req.body.name);
  setValue(req.body.field, req.body.name);
}
