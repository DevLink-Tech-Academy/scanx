require "net/ldap"

class DirectorySearchController < ApplicationController
  def search
    ldap = Net::LDAP.new(host: "ldap.example.com")
    filter = Net::LDAP::Filter.construct("(uid=#{params[:uid]})") # expect-finding: rb.ldap-injection  covers: net-ldap
    Net::LDAP::Filter.eq("uid", params[:uid]) # expect-finding: rb.ldap-injection  covers: net-ldap
    ldap.search(base: "dc=example,dc=com", filter: "(mail=#{params[:mail]})") # expect-finding: rb.ldap-injection  covers: net-ldap
    filter
  end

  # Hardened: escaped values, the escaping constructor, a fixed filter.
  def search_safe
    ldap = Net::LDAP.new(host: "ldap.example.com")
    Net::LDAP::Filter.construct("(uid=#{Net::LDAP::Filter.escape(params[:uid])})")
    Net::LDAP::Filter.equals("uid", params[:uid])
    ldap.search(base: "dc=example,dc=com", filter: Net::LDAP::Filter.equals("mail", params[:mail]))
    ldap.search(base: "dc=example,dc=com", filter: "(objectClass=person)")
  end

  # Review S4: a search with a filter: keyword on something that is not LDAP.
  def product_search
    Product.search(filter: params[:filter])
    @ldap.search(base: "dc=example,dc=com", filter: "(cn=#{params[:cn]})") # expect-finding: rb.ldap-injection  covers: net-ldap
  end
end
