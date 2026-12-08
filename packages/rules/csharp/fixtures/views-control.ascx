<%@ Control Language="C#" AutoEventWireup="true" CodeBehind="Menu.ascx.cs" Inherits="Shop.Menu" %>
<%-- A clean user control: encoded output, encoded binding, constants. --%>
<ul>
  <li><%: Model.Title %></li>
  <li><%= "static" %></li>
  <li><%= 42 %></li>
  <li><%= lnk.ClientID %></li>
  <li><a href='<%= ResolveUrl("~/home") %>'>home</a></li>
  <li><script src='<%=Page.ResolveUrl("~/Resources/menu.js")%>'></script></li>
  <li><img src="<%= this.ResolveClientUrl("~/logo.png") %>" /></li>
</ul>
