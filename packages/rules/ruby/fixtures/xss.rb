class CommentsController < ApplicationController
  # html_safe / raw mark request data as already-escaped HTML.
  def preview
    @body = params[:body].html_safe # expect-finding: rb.xss  covers: html_safe
    render html: "<p>#{params[:q]}</p>".html_safe # expect-finding: rb.xss  covers: html_safe
    flash[:notice] = "Saved #{params[:title]}".html_safe # expect-finding: rb.xss  covers: html_safe
  end

  def raw_output
    render html: raw(params[:body]) # expect-finding: rb.xss  covers: raw
    @banner = view_context.raw(cookies[:banner]) # expect-finding: rb.xss  covers: raw
  end

  # Rails < 5.1: render text: answers text/html, unescaped.
  def legacy
    render text: "Hello #{params[:name]}" # expect-finding: rb.xss  covers: render text:
    render(text: params[:msg], status: 200) # expect-finding: rb.xss  covers: render text:
  end

  def safe_buffer
    buf = ActiveSupport::SafeBuffer.new
    buf.safe_concat(params[:footer]) # expect-finding: rb.xss  covers: safe_concat
    buf
  end

  # content_tag escapes plain content, but an html_safe argument is a sink.
  def tags
    content_tag(:div, params[:x].html_safe) # expect-finding: rb.xss  covers: content_tag
  end
end

module LinksHelper
  # A request-chosen href: javascript: URLs run in the page.
  def profile_link
    link_to "Website", params[:website] # expect-finding: rb.xss  covers: link_to href
    link_to("Back", request.referer, class: "btn") # expect-finding: rb.xss  covers: link_to href
    link_to "x", "javascript:#{params[:x]}" # expect-finding: rb.xss  covers: link_to href
  end
end

class SafeCommentsController < ApplicationController
  # Hardened: escaped or sanitized data, literals, escaped renders (render
  # html: escapes a string that is not html_safe), plain text, JSON, route
  # helpers as hrefs, link text (escaped).
  def show
    "<b>x</b>".html_safe
    render html: params[:q]
    render html: "<p>#{ERB::Util.html_escape(params[:q])}</p>".html_safe
    render html: "<p>#{h(params[:q])}</p>".html_safe
    @bio = sanitize(params[:bio]).html_safe
    @plain = strip_tags(params[:bio]).html_safe
    @user = User.find(params[:id])
    link_to "u", @user
    link_to "Post", Post.find_by(slug: params[:slug])
    @draft = Post.new(params[:post])
    link_to "Draft", @draft
    @esc = CGI.escapeHTML(params[:x]).html_safe
    render plain: params[:q]
    render json: @user
    render json: { q: params[:q] }
    raw(t("welcome.banner"))
    link_to "Home", root_path
    link_to params[:name], user_path(params[:id])
    link_to @user.name, @user
    content_tag(:p, params[:q])
    content_tag(:div, params[:q]).html_safe
    link_to "Next", params.permit(:q).merge(page: 2)
    link_to "Sort", sort: params[:sort]
    Arel::Nodes.raw(params[:q])
  end
end
