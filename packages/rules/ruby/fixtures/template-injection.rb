require "erb"

class PagesController < ApplicationController
  def inline
    render inline: params[:template] # expect-finding: rb.template-injection  covers: render inline:
    render(inline: "<h1>#{params[:title]}</h1>", layout: true) # expect-finding: rb.template-injection  covers: render inline:
  end

  # Hardened: a fixed template; request data only as a template variable.
  def inline_safe
    @title = params[:title]
    render inline: "<h1><%= @title %></h1>"
  end

  def erb
    tpl = params[:tpl]
    ERB.new(tpl).result(binding) # expect-finding: rb.template-injection  covers: ERB / Erubi
    Erubi::Engine.new("Hello #{tpl}").src # expect-finding: rb.template-injection  covers: ERB / Erubi
    ERB.new(File.read("app/views/static/page.erb")).result(binding)
  end

  def haml
    Haml::Engine.new(params[:tpl]).render # expect-finding: rb.template-injection  covers: Haml
    Haml::Engine.new("%p= name").render(Object.new, name: params[:name])
  end

  def liquid
    Liquid::Template.parse(params[:tpl]).render # expect-finding: rb.template-injection  covers: Liquid
    Liquid::Template.parse("Hi {{ name }}").render("name" => params[:name])
  end
end
