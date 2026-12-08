require "nokogiri"
require "rexml/document"

class DirectoryController < ApplicationController
  def nokogiri
    doc = Nokogiri::XML(File.read("users.xml"))
    doc.xpath("//user[@name='#{params[:name]}']") # expect-finding: rb.xpath-injection  covers: Nokogiri
    doc.at_xpath("//user[@id=#{params[:id]}]") # expect-finding: rb.xpath-injection  covers: Nokogiri
  end

  # Hardened: XPath variable bindings; a number.
  def nokogiri_safe
    doc = Nokogiri::XML(File.read("users.xml"))
    doc.xpath("//user[@name=$name]", nil, name: params[:name])
    doc.at_xpath("//user[@id=#{params[:id].to_i}]")
  end

  def rexml
    doc = REXML::Document.new(File.read("users.xml"))
    REXML::XPath.first(doc, "//user[@name='#{params[:name]}']") # expect-finding: rb.xpath-injection  covers: REXML
    REXML::XPath.match(doc, "//user[@role='#{params[:role]}']") # expect-finding: rb.xpath-injection  covers: REXML
  end

  # Hardened: REXML variable bindings.
  def rexml_safe
    doc = REXML::Document.new(File.read("users.xml"))
    REXML::XPath.first(doc, "//user[@name=$name]", {}, "name" => params[:name])
  end
end
