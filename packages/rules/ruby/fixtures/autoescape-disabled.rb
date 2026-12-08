# config/initializers/haml.rb
Haml::Template.options[:escape_html] = false # expect-finding: rb.autoescape-disabled  covers: Haml
Haml::Template.options[:escape_html] = true
Haml::Options.defaults[:escape_html] = false # expect-finding: rb.autoescape-disabled  covers: Haml

class Report
  def render_haml(source, user)
    Haml::Engine.new(source, escape_html: false).render(binding) # expect-finding: rb.autoescape-disabled  covers: Haml
    Haml::Engine.new(source, :escape_html => false).render(binding) # expect-finding: rb.autoescape-disabled  covers: Haml
    Haml::Template.new(escape_html: false) { source }.render # expect-finding: rb.autoescape-disabled  covers: Haml
    Haml::Engine.new(source, escape_html: true).render(binding)
    Haml::Engine.new(source).render(binding)
  end

  def render_slim(source)
    Slim::Template.new(disable_escape: true) { source }.render # expect-finding: rb.autoescape-disabled  covers: Slim
    Slim::Engine.set_options(disable_escape: true) # expect-finding: rb.autoescape-disabled  covers: Slim
    Slim::Engine.options[:disable_escape] = true # expect-finding: rb.autoescape-disabled  covers: Slim
    Slim::Engine.set_options(pretty: true)
    Slim::Template.new(disable_escape: false) { source }.render
  end
end

# config/application.rb: <, > and & stay raw in JSON embedded in a page.
Rails.application.config.active_support.escape_html_entities_in_json = false # expect-finding: rb.autoescape-disabled  covers: ActiveSupport JSON encoding
ActiveSupport.escape_html_entities_in_json = false # expect-finding: rb.autoescape-disabled  covers: ActiveSupport JSON encoding
ActiveSupport::JSON::Encoding.escape_html_entities_in_json = false # expect-finding: rb.autoescape-disabled  covers: ActiveSupport JSON encoding
Rails.application.config.active_support.escape_html_entities_in_json = true
