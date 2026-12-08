import * as ejs from "ejs";
import * as pug from "pug";
function ejsRender(req: any) {
  return ejs.render(req.body.template, {}); // expect-finding: js.template-injection covers: ejs
}
function pugCompile(req: any) {
  return pug.compile(req.query.tpl); // expect-finding: js.template-injection covers: pug
}
function handlebars(req: any) {
  return Handlebars.compile(req.body.tpl); // expect-finding: js.template-injection covers: Handlebars
}
function nunjucksString(req: any) {
  return nunjucks.renderString(req.body.tpl, {}); // expect-finding: js.template-injection covers: Nunjucks
}
function lodashTemplate(req: any) {
  return _.template(req.body.tpl); // expect-finding: js.template-injection covers: lodash.template
}
// Hardened: user data only in the CONTEXT, never in the template text.
function contextOnly(req: any) {
  return ejs.render("<p><%= name %></p>", { name: req.query.name });
}

// Depth parity: Mustache compiles its first argument as a template.
function mustacheRender(req: any) {
  return Mustache.render("<h1>" + req.body.title + "</h1>", {}); // expect-finding: js.template-injection covers: Mustache
}
// Hardened: constant template, user data in the view.
function mustacheSafe(req: any) {
  return Mustache.render("<h1>{{title}}</h1>", { title: req.body.title });
}
