class DocsController < ApplicationController
  def show
    render file: "public/docs/#{params[:page]}" # expect-finding: rb.file-inclusion  covers: render file: / template:
    render template: params[:template] # expect-finding: rb.file-inclusion  covers: render file: / template:
    render(template: "docs/#{params[:t]}", layout: false) # expect-finding: rb.file-inclusion  covers: render file: / template:
  end

  def plugins
    require params[:plugin] # expect-finding: rb.file-inclusion  covers: require / load
    load "plugins/#{params[:name]}.rb" # expect-finding: rb.file-inclusion  covers: require / load
    require_relative "plugins/#{params[:name]}" # expect-finding: rb.file-inclusion  covers: require / load
  end

  # Hardened: fixed templates and libraries; a receiver's load is not Kernel#load.
  def safe
    render template: "docs/show"
    render file: "public/404.html", status: 404
    require "json"
    load "config/extra.rb"
    Settings.load(params[:profile])
  end
end
