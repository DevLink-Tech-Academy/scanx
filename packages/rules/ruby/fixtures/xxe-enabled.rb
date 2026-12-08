require "nokogiri"
require "libxml"

class ImportsController < ApplicationController
  def nokogiri
    xml = request.body.read
    Nokogiri::XML(xml) { |config| config.noent } # expect-finding: rb.xxe-enabled  covers: Nokogiri
    Nokogiri::XML(xml) { |config| config.strict.noent.dtdload } # expect-finding: rb.xxe-enabled  covers: Nokogiri
    Nokogiri::XML(xml) do |config|
      config.dtdload # expect-finding: rb.xxe-enabled  covers: Nokogiri
    end
    Nokogiri::XML(xml, nil, nil, Nokogiri::XML::ParseOptions::NOENT) # expect-finding: rb.xxe-enabled  covers: Nokogiri
    Nokogiri::XML::Document.parse(xml, nil, "UTF-8", Nokogiri::XML::ParseOptions::DTDLOAD | Nokogiri::XML::ParseOptions::DTDVALID) # expect-finding: rb.xxe-enabled  covers: Nokogiri
    opts = Nokogiri::XML::ParseOptions.new.noent # expect-finding: rb.xxe-enabled  covers: Nokogiri
    Nokogiri::XML::Document.parse(xml) { |cfg| cfg.recover.noent } # expect-finding: rb.xxe-enabled  covers: Nokogiri
    Nokogiri::XML(xml) { |config| settings.noent }
    opts
  end

  def libxml
    LibXML::XML.default_substitute_entities = true # expect-finding: rb.xxe-enabled  covers: LibXML
    LibXML::XML.default_load_external_dtd = true # expect-finding: rb.xxe-enabled  covers: LibXML
    LibXML::XML::Parser.string(request.body.read, options: LibXML::XML::Parser::Options::NOENT) # expect-finding: rb.xxe-enabled  covers: LibXML
  end

  # Safe twins: the defaults (no entity expansion, no network), explicit hardening.
  def safe
    xml = request.body.read
    Nokogiri::XML(xml)
    Nokogiri::XML(xml) { |config| config.strict.nonet }
    Nokogiri::XML(xml, nil, nil, Nokogiri::XML::ParseOptions::STRICT | Nokogiri::XML::ParseOptions::NONET)
    LibXML::XML.default_substitute_entities = false
    LibXML::XML::Parser.string(xml)
    REXML::Document.new(xml)
    # An unrelated noent / dtdload method (not a Nokogiri parse-config block or a ParseOptions chain).
    settings.noent
    rows.each { |config| config.dtdload }
    Report.new(xml).noent
  end
end
