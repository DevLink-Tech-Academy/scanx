<%@ Page Language="C#" ValidateRequest="false" EnableViewStateMac="false" EnableEventValidation="false" Inherits="Shop.Search" %> <%-- expect-finding: cs.aspx-validate-request-off expect-finding: cs.aspx-viewstate-mac-off expect-finding: cs.aspx-event-validation-off covers: Web Forms page directives --%>
<%-- Web Forms output encoding, data binding, forms. --%>
<html><body>
<p><%= Request.QueryString["q"] %></p> <%-- expect-finding: cs.view-raw-output expect-finding: cs.xss covers: Web Forms <%= %> --%>
<p><%= ViewData["Message"] %></p> <%-- expect-finding: cs.view-raw-output expect-finding: cs.xss --%>
<p><%: Request.QueryString["q"] %></p>
<p><%= Html.Encode(Model.Name) %></p>
<p><%= Html.ActionLink("Home", "Index") %></p>
<img src='<%= Url.Content("~/logo.png") %>' />
<script>var q = '<%: Request.QueryString["q"] %>';</script> <%-- expect-finding: cs.view-script-context --%>
<asp:Repeater ID="rows" runat="server"><ItemTemplate>
  <li><%# Eval("Name") %></li> <%-- expect-finding: cs.view-bind-eval covers: Web Forms data binding --%>
  <li><%#: Eval("Name") %></li>
  <li><%# HttpUtility.HtmlEncode(Eval("Name")) %></li>
  <asp:Label ID="n" Text='<%# Eval("Name") %>' runat="server" />
</ItemTemplate></asp:Repeater>
<form id="form1" runat="server"></form>
<form method="post" action="/legacy/save"></form> <%-- expect-finding: cs.view-form-no-antiforgery covers: Web Forms <form> --%>
<% using (Html.BeginForm("Save", "Legacy")) { %> <%-- expect-finding: cs.view-form-no-antiforgery --%>
  <input name="a" />
<% } %>
<% using (Html.BeginForm("Save", "Legacy")) { %>
  <%= Html.AntiForgeryToken() %>
<% } %>
</body></html>
